package mysql

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"strings"
	"sync"

	gmysql "github.com/go-sql-driver/mysql"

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
			ErrorCode:   classifyMySQLFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "MySQL authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

type nopMySQLLogger struct{}

func (nopMySQLLogger) Print(...any) {}

type ioErrConn struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (c *ioErrConn) record(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
}

func (c *ioErrConn) lastErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *ioErrConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.record(err)
	return n, err
}

func (c *ioErrConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.record(err)
	return n, err
}

func pingWithAuth(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var (
		mu       sync.Mutex
		tracked  *ioErrConn
	)
	cfg := gmysql.NewConfig()
	cfg.User = cred.Username
	cfg.Passwd = cred.Password
	cfg.Net = "tcp"
	cfg.Addr = netutil.TargetAddr(target)
	cfg.Timeout = netutil.TimeoutFromContext(ctx)
	cfg.AllowNativePasswords = true
	cfg.Logger = nopMySQLLogger{}
	cfg.DialFunc = func(dctx context.Context, _ string, addr string) (net.Conn, error) {
		raw, dialErr := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
		if dialErr != nil {
			return nil, netutil.ContextError(ctx, dialErr)
		}
		wrapped := &ioErrConn{Conn: netutil.BindConn(ctx, raw)}
		mu.Lock()
		tracked = wrapped
		mu.Unlock()
		return wrapped, nil
	}

	connector, err := gmysql.NewConnector(cfg)
	if err != nil {
		return err
	}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()

	if err := db.PingContext(ctx); err != nil {
		if isExplicitMySQLAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		if errors.Is(err, gmysql.ErrInvalidConn) {
			mu.Lock()
			conn := tracked
			mu.Unlock()
			if conn != nil {
				if underlying := conn.lastErr(); underlying != nil {
					err = underlying
				}
			}
		}
		return netutil.ContextError(ctx, err)
	}
	return nil
}

func isExplicitMySQLAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "access denied") || strings.Contains(text, "1045")
}

func classifyMySQLFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if !isExplicitMySQLAuthFailure(err) {
		if code, ok := netutil.ClassifyContextError(err); ok {
			return code
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "access denied"), strings.Contains(text, "authentication"), strings.Contains(text, "password"), strings.Contains(text, "credential"), strings.Contains(text, "1045"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
