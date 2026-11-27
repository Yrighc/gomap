package rdp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	grdpcore "github.com/sergei-bronnikov/grdp/core"
	"github.com/sergei-bronnikov/grdp/plugin"
	"github.com/sergei-bronnikov/grdp/protocol/nla"
	"github.com/sergei-bronnikov/grdp/protocol/pdu"
	"github.com/sergei-bronnikov/grdp/protocol/sec"
	"github.com/sergei-bronnikov/grdp/protocol/t125"
	"github.com/sergei-bronnikov/grdp/protocol/t125/gcc"
	"github.com/sergei-bronnikov/grdp/protocol/tpkt"
	"github.com/sergei-bronnikov/grdp/protocol/x224"
	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type transportMode string

const (
	transportModeHybrid transportMode = "hybrid"
	transportModeTLS    transportMode = "tls"
	transportModeRDP    transportMode = "rdp"
)

type transportAttempt struct {
	mode     transportMode
	protocol uint32
}

type rdpSession interface {
	OnClose(func())
	OnReady(func())
	OnError(func(error))
	SetRequestedProtocol(uint32)
	Connect() error
	Close() error
}

var transportAttempts = defaultTransportAttempts
var loginRDP = defaultLoginRDP
var openRDPSession = defaultOpenRDPSession

var errNegotiationClosed = errors.New("rdp negotiation closed by server")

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
			ErrorCode:   classifyRDPFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "RDP authentication succeeded",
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

	attempts, err := transportAttempts(ctx, target)
	if err != nil {
		return err
	}
	var lastRetryableErr error
	for _, attempt := range attempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		err = loginRDP(ctx, target, cred, attempt)
		if err == nil {
			return nil
		}
		code := classifyRDPFailure(err)
		if code == result.ErrorCodeCanceled || code == result.ErrorCodeTimeout {
			return netutil.ContextError(ctx, err)
		}
		if shouldTryNextTransport(code) {
			lastRetryableErr = err
			continue
		}
		return err
	}
	if lastRetryableErr != nil {
		return lastRetryableErr
	}
	return context.DeadlineExceeded
}

func defaultTransportAttempts(context.Context, strategy.Target) ([]transportAttempt, error) {
	return []transportAttempt{
		{mode: transportModeHybrid, protocol: x224.PROTOCOL_HYBRID},
		{mode: transportModeTLS, protocol: x224.PROTOCOL_SSL},
		{mode: transportModeRDP, protocol: x224.PROTOCOL_RDP},
	}, nil
}

func defaultLoginRDP(ctx context.Context, target strategy.Target, cred strategy.Credential, attempt transportAttempt) error {
	if ctx == nil {
		ctx = context.Background()
	}
	session, err := openRDPSession(ctx, target, cred)
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()

	readyCh := make(chan struct{}, 1)
	errCh := make(chan error, 1)
	pushErr := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	session.OnError(pushErr)
	session.OnClose(func() {
		pushErr(errNegotiationClosed)
	})
	session.OnReady(func() {
		select {
		case readyCh <- struct{}{}:
		default:
		}
	})

	session.SetRequestedProtocol(attempt.protocol)
	if err := session.Connect(); err != nil {
		return netutil.ContextError(ctx, fmt.Errorf("x224 connect: %w", err))
	}

	select {
	case <-readyCh:
		return nil
	case err := <-errCh:
		if ctx.Err() != nil {
			return netutil.ContextError(ctx, err)
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func defaultOpenRDPSession(ctx context.Context, target strategy.Target, cred strategy.Credential) (rdpSession, error) {
	domain, username := splitRDPUsername(cred.Username)
	cc, err := netutil.DialTCP(ctx, netutil.TargetAddr(target))
	if err != nil {
		return nil, err
	}

	socket := grdpcore.NewSocketLayer(cc)
	clientTPKT := tpkt.New(socket, nla.NewNTLMv2(domain, username, cred.Password))
	x224Client := x224.New(clientTPKT)
	mcsClient := t125.NewMCSClient(x224Client, gcc.US, gcc.KT_IBM_101_102_KEYS, 0)
	secClient := sec.NewClient(mcsClient)
	pduClient := pdu.NewClient(secClient)
	channels := plugin.NewChannels(secClient)

	mcsClient.SetClientDesktop(800, 600)
	secClient.SetUser(username)
	secClient.SetPwd(cred.Password)
	secClient.SetDomain(domain)
	clientTPKT.SetFastPathListener(secClient)
	secClient.SetFastPathListener(pduClient)
	secClient.SetChannelSender(mcsClient)
	channels.SetChannelSender(secClient)

	return &grdpLoginSession{
		conn: cc,
		tpkt: clientTPKT,
		x224: x224Client,
		pdu:  pduClient,
	}, nil
}

func splitRDPUsername(username string) (string, string) {
	if domain, user, ok := strings.Cut(username, `\`); ok {
		return domain, user
	}
	if user, domain, ok := strings.Cut(username, "@"); ok {
		return domain, user
	}
	return "", username
}

func shouldTryNextTransport(code result.ErrorCode) bool {
	switch code {
	case result.ErrorCodeConnection, result.ErrorCodeInsufficientConfirmation:
		return true
	default:
		return false
	}
}

func classifyRDPFailure(err error) result.ErrorCode {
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
	case strings.Contains(text, "authentication"),
		strings.Contains(text, "logon failure"),
		strings.Contains(text, "wrong password"),
		strings.Contains(text, "access denied"),
		strings.Contains(text, "credssp"),
		strings.Contains(text, "ntlm"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"),
		strings.Contains(text, "connect"),
		strings.Contains(text, "connection"),
		strings.Contains(text, "refused"),
		strings.Contains(text, "reset by peer"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "no route"),
		strings.Contains(text, "eof"),
		strings.Contains(text, "negotiation closed"),
		strings.Contains(text, "closed before authentication"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}

type grdpLoginSession struct {
	conn io.Closer
	tpkt *tpkt.TPKT
	x224 *x224.X224
	pdu  *pdu.Client
}

func (s *grdpLoginSession) OnClose(fn func()) {
	s.x224.On("close", fn)
	s.pdu.On("close", func() {
		fn()
	})
}

func (s *grdpLoginSession) OnReady(fn func()) {
	s.pdu.On("ready", fn)
}

func (s *grdpLoginSession) OnError(fn func(error)) {
	s.x224.On("error", fn)
	s.pdu.On("error", fn)
}

func (s *grdpLoginSession) SetRequestedProtocol(protocol uint32) {
	s.x224.SetRequestedProtocol(protocol)
}

func (s *grdpLoginSession) Connect() error {
	return s.x224.Connect()
}

func (s *grdpLoginSession) Close() error {
	// 直接关闭受 ContextConn 保护的底层连接，避免调用 SocketLayer.Close() 读取未加锁的 s.tlsConn 触发数据竞争。
	if s.conn != nil {
		return s.conn.Close()
	}
	if s.tpkt != nil {
		return s.tpkt.Close()
	}
	return nil
}
