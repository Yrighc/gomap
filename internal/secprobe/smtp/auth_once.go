package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	stdsmtp "net/smtp"
	"strings"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type smtpClient interface {
	Extension(string) (bool, string)
	StartTLS(*tls.Config) error
	Auth(stdsmtp.Auth) error
	Quit() error
	Close() error
}

type smtpDialPlan struct {
	implicitTLS   bool
	allowStartTLS bool
}

var dialSMTPClient = defaultDialSMTPClient

var errSMTPUnsupportedAuth = errors.New("smtp server does not advertise AUTH PLAIN or AUTH LOGIN")

type Authenticator struct {
	auth func(context.Context, strategy.Target, strategy.Credential) error
}

func NewAuthenticator(auth func(context.Context, strategy.Target, strategy.Credential) error) Authenticator {
	if auth == nil {
		auth = authWithCredential
	}
	return Authenticator{auth: auth}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.auth(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifySMTPFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "SMTP authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func authWithCredential(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	addr := netutil.TargetAddr(target)
	plan := buildDialPlan(target)
	var lastErr error
	for _, mechanism := range []string{"PLAIN", "LOGIN"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempted, err := attemptSMTPAuth(ctx, target, addr, plan, cred, mechanism)
		if !attempted {
			continue
		}
		if err == nil {
			return nil
		}
		lastErr = err
		if isTerminalSMTPFailure(classifySMTPFailure(err)) {
			return err
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return errSMTPUnsupportedAuth
}

func buildDialPlan(target strategy.Target) smtpDialPlan {
	if target.Port == 465 || strings.EqualFold(target.Protocol, "smtps") {
		return smtpDialPlan{implicitTLS: true}
	}
	return smtpDialPlan{allowStartTLS: true}
}

func defaultDialSMTPClient(ctx context.Context, addr string, plan smtpDialPlan) (smtpClient, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	if plan.implicitTLS {
		conn, err := netutil.DialTLS(ctx, addr, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
		})
		if err != nil {
			return nil, err
		}
		client, err := stdsmtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return nil, netutil.ContextError(ctx, err)
		}
		return client, nil
	}

	conn, err := netutil.DialTCP(ctx, addr)
	if err != nil {
		return nil, err
	}
	client, err := stdsmtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, netutil.ContextError(ctx, err)
	}
	if !plan.allowStartTLS {
		return client, nil
	}
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
		}); err != nil {
			_ = client.Close()
			return nil, netutil.ContextError(ctx, err)
		}
	}
	return client, nil
}

func attemptSMTPAuth(ctx context.Context, target strategy.Target, addr string, plan smtpDialPlan, cred strategy.Credential, mechanism string) (bool, error) {
	client, err := dialSMTPClient(ctx, addr, plan)
	if err != nil {
		return true, netutil.ContextError(ctx, err)
	}
	succeeded := false
	defer func() {
		if succeeded && ctx.Err() == nil {
			_ = client.Quit()
		}
		_ = client.Close()
	}()

	mechanisms := advertisedSMTPAuthMechanisms(client)
	if _, ok := mechanisms[mechanism]; !ok {
		return false, nil
	}

	switch mechanism {
	case "PLAIN":
		err = client.Auth(stdsmtp.PlainAuth("", cred.Username, cred.Password, authHost(target)))
	case "LOGIN":
		err = client.Auth(&loginAuth{username: cred.Username, password: cred.Password, state: loginStateUsername})
	default:
		return false, nil
	}
	if err != nil {
		if !isExplicitSMTPAuthFailure(err) {
			return true, netutil.ContextError(ctx, err)
		}
		return true, err
	}
	succeeded = true
	return true, nil
}

func advertisedSMTPAuthMechanisms(client smtpClient) map[string]struct{} {
	mechanisms := map[string]struct{}{}
	ok, params := client.Extension("AUTH")
	if !ok {
		return mechanisms
	}
	for _, token := range strings.Fields(strings.ToUpper(params)) {
		mechanisms[token] = struct{}{}
	}
	return mechanisms
}

func authHost(target strategy.Target) string {
	if strings.TrimSpace(target.Host) != "" {
		return target.Host
	}
	return target.IP
}

func isExplicitSMTPAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "535") || strings.Contains(text, "534") ||
		strings.Contains(text, "authentication failed") || strings.Contains(text, "auth failed")
}

func classifySMTPFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "auth"), strings.Contains(text, "authentication"), strings.Contains(text, "535"), strings.Contains(text, "534"), strings.Contains(text, "credentials"), strings.Contains(text, "username"), strings.Contains(text, "password"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "handshake"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}

func isTerminalSMTPFailure(code result.ErrorCode) bool {
	return code == result.ErrorCodeCanceled || code == result.ErrorCodeTimeout || code == result.ErrorCodeConnection
}

type loginAuth struct {
	username string
	password string
	state    loginAuthState
}

type loginAuthState int

const (
	loginStateUsername loginAuthState = iota
	loginStatePassword
	loginStateDone
)

func (a *loginAuth) Start(_ *stdsmtp.ServerInfo) (string, []byte, error) {
	a.state = loginStateUsername
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		a.state = loginStateDone
		return nil, nil
	}

	challenge := strings.ToLower(strings.TrimSpace(string(fromServer)))
	switch a.state {
	case loginStateUsername:
		a.state = loginStatePassword
		return []byte(a.username), nil
	case loginStatePassword:
		a.state = loginStateDone
		return []byte(a.password), nil
	default:
		if strings.Contains(challenge, "password") {
			return []byte(a.password), nil
		}
		return nil, nil
	}
}
