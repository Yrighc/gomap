package smb

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/hirochachacha/go-smb2"
	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type smbSession interface {
	Mount(string) error
	Logoff() error
}

type managedSMBSession struct {
	conn    net.Conn
	session *smb2.Session
	ctx     context.Context
}

var errSMBGuestOrNullSession = errors.New("smb guest/null session does not confirm credential validity")

func (s *managedSMBSession) Mount(share string) error {
	session := s.sessionWithContext()
	fs, err := session.Mount(share)
	if err != nil {
		return err
	}
	return fs.Umount()
}

func (s *managedSMBSession) Logoff() error {
	var logoffErr error
	if s.session != nil && (s.ctx == nil || s.ctx.Err() == nil) {
		logoffErr = s.sessionWithContext().Logoff()
	}
	if s.conn != nil {
		if closeErr := s.conn.Close(); logoffErr == nil {
			logoffErr = closeErr
		}
	}
	return logoffErr
}

func (s *managedSMBSession) sessionWithContext() *smb2.Session {
	if s.ctx == nil {
		return s.session
	}
	return s.session.WithContext(s.ctx)
}

var dialSMBSession = defaultDialSMBSession

var openSMBConn = func(ctx context.Context, _ string, address string, cred strategy.Credential) (smbSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cc, err := netutil.DialTCP(ctx, address)
	if err != nil {
		return nil, err
	}

	session, err := newSMBDialer(cred).DialContext(ctx, cc)
	if err != nil {
		_ = cc.Close()
		if isSMBGuestOrNullSessionError(err) {
			return nil, errSMBGuestOrNullSession
		}
		if !isExplicitSMBAuthFailure(err) {
			return nil, netutil.ContextError(ctx, err)
		}
		return nil, err
	}

	return &managedSMBSession{
		conn:    cc,
		session: session,
		ctx:     ctx,
	}, nil
}

type Authenticator struct {
	login func(context.Context, strategy.Target, strategy.Credential) error
}

func NewAuthenticator(login func(context.Context, strategy.Target, strategy.Credential) error) Authenticator {
	if login == nil {
		login = loginOnce
	}
	return Authenticator{login: login}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.login(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifySMBFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    `SMB authentication succeeded by mounting IPC$`,
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func loginOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	session, err := dialSMBSession(ctx, netutil.TargetAddr(target), cred)
	if session != nil {
		defer func() { _ = session.Logoff() }()
	}
	return err
}

func defaultDialSMBSession(ctx context.Context, address string, cred strategy.Credential) (smbSession, error) {
	session, err := openSMBConn(ctx, "tcp", address, cred)
	if err != nil {
		return nil, err
	}

	if err := session.Mount("IPC$"); err != nil {
		_ = session.Logoff()
		return nil, netutil.ContextError(ctx, err)
	}
	return session, nil
}

func newSMBDialer(cred strategy.Credential) *smb2.Dialer {
	domain, username := splitSMBUsername(cred.Username)
	return &smb2.Dialer{
		Negotiator: smb2.Negotiator{
			RequireMessageSigning: true,
		},
		Initiator: &smb2.NTLMInitiator{
			User:     username,
			Password: cred.Password,
			Domain:   domain,
		},
	}
}

func isSMBGuestOrNullSessionError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "guest account doesn't support signing") ||
		strings.Contains(text, "anonymous account doesn't support signing")
}

func splitSMBUsername(username string) (string, string) {
	if domain, user, ok := strings.Cut(username, `\`); ok {
		return domain, user
	}
	if user, domain, ok := strings.Cut(username, "@"); ok {
		return domain, user
	}
	return "", username
}

func isExplicitSMBAuthFailure(err error) bool {
	var responseErr *smb2.ResponseError
	if errors.As(err, &responseErr) {
		return classifySMBResponse(responseErr.Error()) == result.ErrorCodeAuthentication
	}
	return false
}

func classifySMBFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if !isExplicitSMBAuthFailure(err) {
		if code, ok := netutil.ClassifyContextError(err); ok {
			return code
		}
	}

	var transportErr *smb2.TransportError
	if errors.As(err, &transportErr) {
		return result.ErrorCodeConnection
	}

	var responseErr *smb2.ResponseError
	if errors.As(err, &responseErr) {
		return classifySMBResponse(responseErr.Error())
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "authentication"),
		strings.Contains(text, "logon"),
		strings.Contains(text, "access denied"),
		strings.Contains(text, "password"),
		strings.Contains(text, "account restriction"),
		strings.Contains(text, "logon type not granted"),
		strings.Contains(text, "must change"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"),
		strings.Contains(text, "connect"),
		strings.Contains(text, "connection"),
		strings.Contains(text, "refused"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "reset by peer"),
		strings.Contains(text, "no route"),
		strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}

func classifySMBResponse(text string) result.ErrorCode {
	lowered := strings.ToLower(text)
	switch {
	case strings.Contains(lowered, "status_logon_failure"),
		strings.Contains(lowered, "status_access_denied"),
		strings.Contains(lowered, "status_account_restriction"),
		strings.Contains(lowered, "status_invalid_logon_hours"),
		strings.Contains(lowered, "status_password_restriction"),
		strings.Contains(lowered, "status_password_expired"),
		strings.Contains(lowered, "status_password_must_change"),
		strings.Contains(lowered, "status_logon_type_not_granted"):
		return result.ErrorCodeAuthentication
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
