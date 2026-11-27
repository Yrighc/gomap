package telnet

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

var errTelnetAuthFailed = errors.New("authentication failed")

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
			ErrorCode:   classifyTelnetFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "Telnet authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func loginWithAuth(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cc, err := netutil.DialTCP(ctx, netutil.TargetAddr(target))
	if err != nil {
		return err
	}
	defer func() { _ = cc.Close() }()

	reader := bufio.NewReader(cc)
	if _, err := reader.ReadString(':'); err != nil {
		return netutil.ContextError(ctx, err)
	}
	if _, err := fmt.Fprintf(cc, "%s\n", cred.Username); err != nil {
		return netutil.ContextError(ctx, err)
	}
	if _, err := reader.ReadString(':'); err != nil {
		return netutil.ContextError(ctx, err)
	}
	if _, err := fmt.Fprintf(cc, "%s\n", cred.Password); err != nil {
		return netutil.ContextError(ctx, err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return netutil.ContextError(ctx, err)
	}
	if !strings.Contains(line, "Welcome") {
		return errTelnetAuthFailed
	}
	return nil
}

func classifyTelnetFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if errors.Is(err, errTelnetAuthFailed) {
		return result.ErrorCodeAuthentication
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "auth"), strings.Contains(text, "login"), strings.Contains(text, "password"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
