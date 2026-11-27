package template

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

const maxTemplateReplyBytes = 64 * 1024

type exchangeFunc func(context.Context, strategy.Target, string) (string, error)

type UnauthorizedChecker struct {
	tpl      UnauthorizedTemplate
	exchange exchangeFunc
}

func NewUnauthorizedChecker(tpl UnauthorizedTemplate, exchange exchangeFunc) UnauthorizedChecker {
	if exchange == nil {
		contains := append([]string(nil), tpl.Matchers.Contains...)
		exchange = func(ctx context.Context, target strategy.Target, request string) (string, error) {
			return exchangeTCP(ctx, target, request, contains)
		}
	}
	return UnauthorizedChecker{tpl: tpl, exchange: exchange}
}

func (c UnauthorizedChecker) CheckUnauthorizedOnce(ctx context.Context, target strategy.Target) registrybridge.Attempt {
	if c.tpl.Transport != "tcp" {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       "unsupported unauthorized template transport",
			ErrorCode:   result.ErrorCodeInsufficientConfirmation,
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}

	reply, err := c.exchange(ctx, target, c.tpl.Request)
	if err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifyTemplateNetworkFailure(err),
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}
	if !containsAll(reply, c.tpl.Matchers.Contains) {
		// 正常阴性结果：目标有响应且未命中未授权特征，Error/ErrorCode 留空以继续后续阶段。
		return registrybridge.Attempt{Result: result.Attempt{
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}

	findingType := result.FindingTypeUnauthorizedAccess
	if parsed, ok := result.ParseFindingType(c.tpl.Success.FindingType); ok {
		findingType = parsed
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Evidence:    c.tpl.Success.Evidence,
		FindingType: findingType,
	}}
}

func exchangeTCP(ctx context.Context, target strategy.Target, request string, stopContains []string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	host := strings.TrimSpace(target.IP)
	if host == "" {
		host = strings.TrimSpace(target.Host)
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(target.Port)))
	if err != nil {
		return "", contextWrappedError(ctx, err)
	}

	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() { _ = conn.Close() })
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		closeConn()
	})
	defer func() {
		closeConn()
		if !stop() {
			<-done
		}
	}()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := conn.Write([]byte(request)); err != nil {
		return "", contextWrappedError(ctx, err)
	}

	var builder strings.Builder
	buf := make([]byte, 4096)
	for builder.Len() < maxTemplateReplyBytes {
		n, readErr := conn.Read(buf)
		if n > 0 {
			remaining := maxTemplateReplyBytes - builder.Len()
			if n > remaining {
				n = remaining
			}
			builder.Write(buf[:n])
			if len(stopContains) > 0 && containsAll(builder.String(), stopContains) {
				return builder.String(), nil
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) && builder.Len() > 0 && ctx.Err() == nil {
				return builder.String(), nil
			}
			return "", contextWrappedError(ctx, readErr)
		}
	}
	return builder.String(), nil
}

func contextWrappedError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("%w: %v", ctxErr, err)
	}
	return err
}

func containsAll(reply string, needles []string) bool {
	for _, needle := range needles {
		if !strings.Contains(reply, needle) {
			return false
		}
	}
	return true
}

func classifyTemplateNetworkFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return result.ErrorCodeCanceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return result.ErrorCodeTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return result.ErrorCodeTimeout
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "context canceled"):
		return result.ErrorCodeCanceled
	case strings.Contains(text, "deadline exceeded"), strings.Contains(text, "timeout"), strings.Contains(text, "timed out"):
		return result.ErrorCodeTimeout
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}

func timeoutFromContext(ctx context.Context) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		if timeout := time.Until(deadline); timeout > 0 {
			return timeout
		}
	}
	return 0
}
