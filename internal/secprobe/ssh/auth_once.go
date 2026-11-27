package ssh

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	gssh "golang.org/x/crypto/ssh"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type Authenticator struct {
	dial func(network, addr string, config *gssh.ClientConfig) (*gssh.Client, error)
}

func NewAuthenticator(dial func(string, string, *gssh.ClientConfig) (*gssh.Client, error)) Authenticator {
	return Authenticator{dial: dial}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.authenticate(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifySSHFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "SSH authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func (a Authenticator) authenticate(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	addr := netutil.TargetAddr(target)
	config := &gssh.ClientConfig{
		User:            cred.Username,
		Auth:            []gssh.AuthMethod{gssh.Password(cred.Password)},
		HostKeyCallback: gssh.InsecureIgnoreHostKey(),
		Timeout:         netutil.TimeoutFromContext(ctx),
	}

	if a.dial != nil {
		client, err := a.dial("tcp", addr, config)
		if err != nil {
			if !isExplicitSSHAuthFailure(err) {
				return netutil.ContextError(ctx, err)
			}
			return err
		}
		if client != nil {
			_ = client.Close()
		}
		return nil
	}

	cc, err := netutil.DialTCP(ctx, addr)
	if err != nil {
		return err
	}
	defer func() { _ = cc.Close() }()

	sshConn, _, _, err := gssh.NewClientConn(cc, addr, config)
	if err != nil {
		if !isExplicitSSHAuthFailure(err) {
			return netutil.ContextError(ctx, err)
		}
		return err
	}
	if sshConn != nil {
		_ = sshConn.Close()
	}
	return nil
}

func isExplicitSSHAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "unable to authenticate") ||
		strings.Contains(text, "permission denied") ||
		strings.Contains(text, "no supported methods remain")
}

func classifySSHFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if !isExplicitSSHAuthFailure(err) {
		if code, ok := netutil.ClassifyContextError(err); ok {
			return code
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "authenticate"),
		strings.Contains(text, "authentication"),
		strings.Contains(text, "permission denied"),
		strings.Contains(text, "unable to authenticate"),
		strings.Contains(text, "no supported methods remain"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"),
		strings.Contains(text, "connect"),
		strings.Contains(text, "connection"),
		strings.Contains(text, "refused"),
		strings.Contains(text, "reset by peer"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "no route"),
		strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
