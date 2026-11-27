package mssql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type mssqlDB interface {
	PingContext(ctx context.Context) error
	Close() error
}

type sqlMSSQLDB struct {
	db *sql.DB
}

func (db sqlMSSQLDB) PingContext(ctx context.Context) error { return db.db.PingContext(ctx) }
func (db sqlMSSQLDB) Close() error                          { return db.db.Close() }

type mssqlContextDialer struct {
	ctx context.Context
}

func (d mssqlContextDialer) DialContext(dctx context.Context, _ string, addr string) (net.Conn, error) {
	if dctx == nil {
		dctx = d.ctx
	}
	raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, netutil.ContextError(d.ctx, err)
	}
	return netutil.BindConn(d.ctx, raw), nil
}

var openMSSQL = func(ctx context.Context, dsn string) (mssqlDB, error) {
	connector, err := mssql.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	connector.Dialer = mssqlContextDialer{ctx: ctx}
	return sqlMSSQLDB{db: sql.OpenDB(connector)}, nil
}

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
			ErrorCode:   classifyMSSQLFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "MSSQL authentication succeeded",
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

	var lastErr error
	for _, dsn := range buildDSNAttempts(target, cred) {
		if err := ctx.Err(); err != nil {
			return err
		}
		db, err := openMSSQL(ctx, dsn)
		if err != nil {
			err = wrapIfContextEnded(ctx, err)
			lastErr = err
			if shouldContinueDSNAttempts(classifyMSSQLFailure(err)) && ctx.Err() == nil {
				continue
			}
			return err
		}

		err = db.PingContext(ctx)
		_ = db.Close()
		if err == nil {
			return nil
		}
		err = wrapIfContextEnded(ctx, err)
		lastErr = err
		if shouldContinueDSNAttempts(classifyMSSQLFailure(err)) && ctx.Err() == nil {
			continue
		}
		return err
	}
	if lastErr != nil {
		return lastErr
	}
	return context.DeadlineExceeded
}

func buildDSNAttempts(target strategy.Target, cred strategy.Credential) []string {
	return []string{
		buildDSN(target, cred, "true"),
		buildDSN(target, cred, "disable"),
	}
}

func buildDSN(target strategy.Target, cred strategy.Credential, encryptMode string) string {
	query := url.Values{
		"database": []string{"master"},
		"encrypt":  []string{encryptMode},
		"app name": []string{"gomap-secprobe"},
	}
	if encryptMode != "disable" {
		query.Set("TrustServerCertificate", "true")
	}

	return (&url.URL{
		Scheme:   "sqlserver",
		User:     url.UserPassword(cred.Username, cred.Password),
		Host:     net.JoinHostPort(netutil.TargetHost(target), strconv.Itoa(target.Port)),
		RawQuery: query.Encode(),
	}).String()
}

func shouldContinueDSNAttempts(code result.ErrorCode) bool {
	switch code {
	case result.ErrorCodeConnection, result.ErrorCodeInsufficientConfirmation:
		return true
	default:
		return false
	}
}

func wrapIfContextEnded(ctx context.Context, err error) error {
	if isExplicitMSSQLAuthFailure(err) {
		return err
	}
	return netutil.ContextError(ctx, err)
}

func isExplicitMSSQLAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "login failed")
}

func classifyMSSQLFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if !isExplicitMSSQLAuthFailure(err) {
		if code, ok := netutil.ClassifyContextError(err); ok {
			return code
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "login failed"),
		strings.Contains(text, "authentication"),
		strings.Contains(text, "password"),
		strings.Contains(text, "credential"):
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

var _ = fmt.Sprint
