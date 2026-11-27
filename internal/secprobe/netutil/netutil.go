package netutil

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

// TargetHost 返回用于建立连接的地址：优先使用 IP，缺失时回退 Host。
func TargetHost(target strategy.Target) string {
	if ip := strings.TrimSpace(target.IP); ip != "" {
		return ip
	}
	return strings.TrimSpace(target.Host)
}

// TargetAddr 返回 host:port 连接地址。
func TargetAddr(target strategy.Target) string {
	return net.JoinHostPort(TargetHost(target), strconv.Itoa(target.Port))
}

// TimeoutFromContext 返回距离 ctx deadline 的剩余时长，无 deadline 时返回 0。
func TimeoutFromContext(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	if deadline, ok := ctx.Deadline(); ok {
		if timeout := time.Until(deadline); timeout > 0 {
			return timeout
		}
	}
	return 0
}

// WatchContextClose 在 ctx 结束时关闭 closer，返回的 stop 函数幂等，多次调用均安全且等待关闭完成。
func WatchContextClose(ctx context.Context, closer io.Closer) func() {
	if ctx == nil || closer == nil {
		return func() {}
	}
	var (
		closeOnce sync.Once
		stopOnce  sync.Once
		stopped   bool
	)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		closeOnce.Do(func() {
			_ = closer.Close()
		})
	})
	return func() {
		stopOnce.Do(func() {
			stopped = stop()
		})
		if !stopped {
			<-done
		}
	}
}

// ContextConn 将 net.Conn 的生命周期与 ctx deadline 和取消绑定，且不允许后续 SetDeadline 放宽预算。
type ContextConn struct {
	net.Conn
	deadline    time.Time
	hasDeadline bool
	stopWatch   func()
	closeOnce   sync.Once
	closeErr    error
}

// BindConn 为已建立的 net.Conn 绑定 ctx deadline 与取消关闭，并保证底层 Close 至多执行一次。
func BindConn(ctx context.Context, conn net.Conn) *ContextConn {
	if conn == nil {
		return nil
	}
	var (
		deadline    time.Time
		hasDeadline bool
	)
	if ctx != nil {
		deadline, hasDeadline = ctx.Deadline()
	}
	if hasDeadline {
		_ = conn.SetDeadline(deadline)
	}
	cc := &ContextConn{
		Conn:        conn,
		deadline:    deadline,
		hasDeadline: hasDeadline,
	}
	if ctx != nil {
		cc.stopWatch = WatchContextClose(ctx, closerFunc(cc.closeUnderlying))
	}
	return cc
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func (c *ContextConn) closeUnderlying() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *ContextConn) clampDeadline(t time.Time) time.Time {
	if !c.hasDeadline {
		return t
	}
	if t.IsZero() || t.After(c.deadline) {
		return c.deadline
	}
	return t
}

func (c *ContextConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(c.clampDeadline(t))
}

func (c *ContextConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(c.clampDeadline(t))
}

func (c *ContextConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(c.clampDeadline(t))
}

func (c *ContextConn) Close() error {
	err := c.closeUnderlying()
	if c.stopWatch != nil {
		c.stopWatch()
	}
	return err
}

// DialTCP 使用 ctx 建连并返回受 deadline 和取消保护的 ContextConn。
func DialTCP(ctx context.Context, addr string) (*ContextConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, ContextError(ctx, err)
	}
	return BindConn(ctx, raw), nil
}

// DialTLS 使用 ctx 建连并执行 TLS 握手，整个过程受同一 ctx deadline 与取消保护。
func DialTLS(ctx context.Context, addr string, cfg *tls.Config) (net.Conn, error) {
	cc, err := DialTCP(ctx, addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(cc, cfg)
	if err := tlsConn.Handshake(); err != nil {
		_ = cc.Close()
		return nil, ContextError(ctx, err)
	}
	return tlsConn, nil
}

// ContextError 在 ctx 已结束时保留其取消/超时语义，同时保留原始错误详情。
func ContextError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			return fmt.Errorf("%w: %v", ctxErr, err)
		}
	}
	return err
}

// ClassifyContextError 优先检查错误或错误文本中的取消/超时语义。
func ClassifyContextError(err error) (result.ErrorCode, bool) {
	if err == nil {
		return "", false
	}
	if errors.Is(err, context.Canceled) {
		return result.ErrorCodeCanceled, true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return result.ErrorCodeTimeout, true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return result.ErrorCodeTimeout, true
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "context canceled"):
		return result.ErrorCodeCanceled, true
	case strings.Contains(text, "deadline exceeded"), strings.Contains(text, "timeout"), strings.Contains(text, "timed out"):
		return result.ErrorCodeTimeout, true
	default:
		return "", false
	}
}
