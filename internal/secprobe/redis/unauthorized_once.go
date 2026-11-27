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

type UnauthorizedChecker struct {
	ping func(context.Context, strategy.Target) error
}

func NewUnauthorizedChecker(ping func(context.Context, strategy.Target) error) UnauthorizedChecker {
	if ping == nil {
		ping = pingWithoutAuth
	}
	return UnauthorizedChecker{ping: ping}
}

func (c UnauthorizedChecker) CheckUnauthorizedOnce(ctx context.Context, target strategy.Target) registrybridge.Attempt {
	if err := c.ping(ctx, target); err != nil {
		code := classifyRedisUnauthorizedFailure(err)
		if code == result.ErrorCodeAuthentication {
			// 目标明确拒绝未认证访问，属于正常未命中，Error/ErrorCode 留空以便进入凭据阶段。
			return registrybridge.Attempt{Result: result.Attempt{
				FindingType: result.FindingTypeUnauthorizedAccess,
			}}
		}
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   code,
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Evidence:    "INFO returned redis_version without authentication",
		FindingType: result.FindingTypeUnauthorizedAccess,
	}}
}

func pingWithoutAuth(ctx context.Context, target strategy.Target) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	timeout := netutil.TimeoutFromContext(ctx)
	client := gredis.NewClient(&gredis.Options{
		Addr:                     netutil.TargetAddr(target),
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

	pong, err := client.Ping(ctx).Result()
	if err != nil {
		if isExplicitRedisAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	if pong != "PONG" {
		return errors.New("redis ping returned unexpected response")
	}
	info, err := client.Info(ctx, "server").Result()
	if err != nil {
		if isExplicitRedisAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	if !strings.Contains(info, "redis_version:") {
		return errors.New("INFO server response missing redis_version")
	}
	return nil
}

func classifyRedisUnauthorizedFailure(err error) result.ErrorCode {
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
	case strings.Contains(text, "noauth"), strings.Contains(text, "wrongpass"), strings.Contains(text, "authentication"), strings.Contains(text, "password"), strings.Contains(text, "operation not permitted"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
