package postgresql

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	pq "github.com/lib/pq"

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
			ErrorCode:   classifyPostgreSQLFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "PostgreSQL authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

type pqContextDialer struct {
	ctx context.Context
}

func (d pqContextDialer) Dial(network, address string) (net.Conn, error) {
	return netutil.DialTCP(d.ctx, address)
}

func (d pqContextDialer) DialTimeout(network, address string, _ time.Duration) (net.Conn, error) {
	return netutil.DialTCP(d.ctx, address)
}

func (d pqContextDialer) DialContext(dctx context.Context, _ string, address string) (net.Conn, error) {
	if dctx == nil {
		dctx = d.ctx
	}
	raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", address)
	if err != nil {
		return nil, netutil.ContextError(d.ctx, err)
	}
	return netutil.BindConn(d.ctx, raw), nil
}

func pingWithAuth(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	dsn := (&url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(cred.Username, cred.Password),
		Host:   net.JoinHostPort(netutil.TargetHost(target), strconv.Itoa(target.Port)),
		RawQuery: url.Values{
			"dbname":  []string{"postgres"},
			"sslmode": []string{"disable"},
		}.Encode(),
	}).String()

	connector, err := pq.NewConnector(dsn)
	if err != nil {
		return err
	}
	connector.Dialer(pqContextDialer{ctx: ctx})

	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()

	if err := db.PingContext(ctx); err != nil {
		if !isExplicitPGAuthFailure(err) {
			return netutil.ContextError(ctx, err)
		}
		return err
	}
	return nil
}

func isExplicitPGAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && (pqErr.Code == "28P01" || pqErr.Code == "28000") {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "password authentication failed")
}

func classifyPostgreSQLFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if !isExplicitPGAuthFailure(err) {
		if code, ok := netutil.ClassifyContextError(err); ok {
			return code
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "password authentication failed"), strings.Contains(text, "authentication"), strings.Contains(text, "password"), strings.Contains(text, "credential"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
