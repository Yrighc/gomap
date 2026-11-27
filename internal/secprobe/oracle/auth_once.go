package oracle

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"

	go_ora "github.com/sijms/go-ora/v2"
	"github.com/sijms/go-ora/v2/network"
	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type oracleDB interface {
	PingContext(ctx context.Context) error
	Close() error
}

type sqlOracleDB struct {
	db *sql.DB
}

var oracleServiceNames = []string{"XEPDB1", "ORCLPDB1", "XE"}

func (db sqlOracleDB) PingContext(ctx context.Context) error { return db.db.PingContext(ctx) }
func (db sqlOracleDB) Close() error                          { return db.db.Close() }

type oracleContextDialer struct {
	ctx context.Context
}

func (d oracleContextDialer) DialContext(dctx context.Context, _ string, address string) (net.Conn, error) {
	if dctx == nil {
		dctx = d.ctx
	}
	raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", address)
	if err != nil {
		return nil, netutil.ContextError(d.ctx, err)
	}
	return netutil.BindConn(d.ctx, raw), nil
}

var _ network.DialerContext = oracleContextDialer{}

var openOracle = func(ctx context.Context, dsn string) (oracleDB, error) {
	connector := go_ora.NewConnector(dsn)
	if oc, ok := connector.(*go_ora.OracleConnector); ok {
		oc.Dialer(oracleContextDialer{ctx: ctx})
	}
	return sqlOracleDB{db: sql.OpenDB(connector)}, nil
}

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
			ErrorCode:   classifyOracleFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "Oracle authentication succeeded",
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

	var lastErr error
	for _, dsn := range buildOracleDSNAttempts(target, cred) {
		if err := ctx.Err(); err != nil {
			return err
		}
		db, err := openOracle(ctx, dsn)
		if err != nil {
			err = wrapIfOracleContextEnded(ctx, err)
			lastErr = err
			if shouldStopOracleAttempts(ctx, classifyOracleFailure(err)) {
				return err
			}
			continue
		}

		err = db.PingContext(ctx)
		_ = db.Close()
		if err == nil {
			return nil
		}
		err = wrapIfOracleContextEnded(ctx, err)
		lastErr = err
		if shouldStopOracleAttempts(ctx, classifyOracleFailure(err)) {
			return err
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return context.DeadlineExceeded
}

func buildOracleDSNAttempts(target strategy.Target, cred strategy.Credential) []string {
	host := netutil.TargetHost(target)
	out := make([]string, 0, len(oracleServiceNames))
	for _, serviceName := range oracleServiceNames {
		out = append(out, (&url.URL{
			Scheme: "oracle",
			User:   url.UserPassword(cred.Username, cred.Password),
			Host:   net.JoinHostPort(host, strconv.Itoa(target.Port)),
			Path:   serviceName,
		}).String())
	}
	return out
}

func wrapIfOracleContextEnded(ctx context.Context, err error) error {
	if isExplicitOracleAuthFailure(err) {
		return err
	}
	return netutil.ContextError(ctx, err)
}

func isExplicitOracleAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "ora-01017") ||
		strings.Contains(text, "invalid username/password") ||
		strings.Contains(text, "logon denied")
}

func classifyOracleFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if !isExplicitOracleAuthFailure(err) {
		if code, ok := netutil.ClassifyContextError(err); ok {
			return code
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "ora-01017"), strings.Contains(text, "invalid username/password"), strings.Contains(text, "logon denied"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "ora-12514"), strings.Contains(text, "ora-12541"), strings.Contains(text, "listener"), strings.Contains(text, "refused"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}

func shouldStopOracleAttempts(ctx context.Context, code result.ErrorCode) bool {
	if ctx.Err() != nil {
		return true
	}
	switch code {
	case result.ErrorCodeAuthentication, result.ErrorCodeCanceled, result.ErrorCodeTimeout:
		return true
	default:
		return false
	}
}
