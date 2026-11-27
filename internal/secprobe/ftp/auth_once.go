package ftp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"

	jftp "github.com/jlaffaye/ftp"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type Authenticator struct {
	login func(context.Context, strategy.Target, strategy.Credential) error
}

func NewAuthenticator(login func(context.Context, strategy.Target, strategy.Credential) error) Authenticator {
	if login == nil {
		login = loginWithAuth
	}
	return Authenticator{login: login}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.login(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifyFTPFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "FTP authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func loginWithAuth(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var (
		mu    sync.Mutex
		conns []*netutil.ContextConn
	)
	defer func() {
		mu.Lock()
		for _, cc := range conns {
			_ = cc.Close()
		}
		mu.Unlock()
	}()

	conn, err := jftp.Dial(
		netutil.TargetAddr(target),
		jftp.DialWithDialFunc(func(_ string, address string) (net.Conn, error) {
			cc, dialErr := netutil.DialTCP(ctx, address)
			if dialErr != nil {
				return nil, dialErr
			}
			mu.Lock()
			conns = append(conns, cc)
			mu.Unlock()
			return cc, nil
		}),
	)
	if err != nil {
		return netutil.ContextError(ctx, err)
	}
	if err := conn.Login(cred.Username, cred.Password); err != nil {
		if isExplicitFTPAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	if ctx.Err() == nil {
		_ = conn.Quit()
	}
	return nil
}

func isExplicitFTPAuthFailure(err error) bool {
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) && tpErr.Code == 530 {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "530") || strings.Contains(text, "login incorrect")
}

func classifyFTPFailure(err error) result.ErrorCode {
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
	case strings.Contains(text, "login"), strings.Contains(text, "auth"), strings.Contains(text, "password"), strings.Contains(text, "530"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
