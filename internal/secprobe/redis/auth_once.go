package redis

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	gredis "github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type Authenticator struct {
	ping func(context.Context, strategy.Target, strategy.Credential) error
}

func NewAuthenticator(ping func(context.Context, strategy.Target, strategy.Credential) error) Authenticator {
	if ping == nil {
		ping = pingWithAuth
	}
	return Authenticator{ping: ping}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.ping(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifyRedisCredentialFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "Redis authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func pingWithAuth(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	timeout := netutil.TimeoutFromContext(ctx)
	client := gredis.NewClient(&gredis.Options{
		Addr:                     netutil.TargetAddr(target),
		Username:                 cred.Username,
		Password:                 cred.Password,
		DialTimeout:              timeout,
		ReadTimeout:              timeout,
		WriteTimeout:             timeout,
		ContextTimeoutEnabled:    true,
		MaxRetries:               -1,
		PoolSize:                 1,
		MaintNotificationsConfig: &maintnotifications.Config{Mode: maintnotifications.ModeDisabled},
		Dialer: func(dctx context.Context, _ string, addr string) (net.Conn, error) {
			raw, dialErr := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
			if dialErr != nil {
				return nil, netutil.ContextError(ctx, dialErr)
			}
			return netutil.BindConn(ctx, raw), nil
		},
	})
	defer func() { _ = client.Close() }()

	if err := client.Ping(ctx).Err(); err != nil {
		if isExplicitRedisAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	return nil
}

func isExplicitRedisAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "wrongpass") ||
		strings.Contains(text, "noauth") ||
		strings.Contains(text, "user is disabled") ||
		strings.Contains(text, "invalid username-password") ||
		strings.Contains(text, "failed to authenticate")
}

func classifyRedisCredentialFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if !isExplicitRedisAuthFailure(err) {
		if code, ok := netutil.ClassifyContextError(err); ok {
			return code
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "wrongpass"), strings.Contains(text, "noauth"), strings.Contains(text, "authentication"), strings.Contains(text, "password"), strings.Contains(text, "user is disabled"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
