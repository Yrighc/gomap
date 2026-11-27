package mssql

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeMSSQLDB struct {
	pingErr error
	closed  bool
}

func (db *fakeMSSQLDB) PingContext(context.Context) error { return db.pingErr }
func (db *fakeMSSQLDB) Close() error {
	db.closed = true
	return nil
}

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 1433, Protocol: "mssql",
	}, strategy.Credential{Username: "sa", Password: "secret"})
	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsFailures(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return errors.New("Login failed for user 'sa'")
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 1433, Protocol: "mssql",
	}, strategy.Credential{Username: "sa", Password: "wrong"})
	if out.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication code, got %+v", out.Result)
	}

	cancelAuth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return context.Canceled
	})
	canceledOut := cancelAuth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 1433, Protocol: "mssql",
	}, strategy.Credential{Username: "sa", Password: "secret"})
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}
}

func TestMSSQLAuthenticatorTriesTLSDSNBeforeFallbackDisable(t *testing.T) {
	originalOpen := openMSSQL
	t.Cleanup(func() { openMSSQL = originalOpen })

	var attempts []string
	openMSSQL = func(_ context.Context, dsn string) (mssqlDB, error) {
		attempts = append(attempts, dsn)
		if len(attempts) == 1 {
			return &fakeMSSQLDB{pingErr: errors.New("tls handshake failed")}, nil
		}
		return &fakeMSSQLDB{}, nil
	}

	out := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 1433, Protocol: "mssql",
	}, strategy.Credential{Username: "sa", Password: "s3cret"})

	if !out.Result.Success || len(attempts) != 2 {
		t.Fatalf("expected success after fallback, got out=%+v attempts=%d", out.Result, len(attempts))
	}
	if extractDSNQueryValue(t, attempts[0], "encrypt") != "true" || !dsnHasTrustServerCertificate(attempts[0]) {
		t.Fatalf("unexpected first dsn: %q", attempts[0])
	}
	if extractDSNQueryValue(t, attempts[1], "encrypt") != "disable" || dsnHasTrustServerCertificate(attempts[1]) {
		t.Fatalf("unexpected second dsn: %q", attempts[1])
	}
}

func TestMSSQLAuthenticatorSilentPreloginCancelTimeoutAndConcurrency(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 128)
				_, _ = conn.Read(buf)
				<-hold
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "mssql"}

	// 1. 亚秒级超时不能因为 fallback 或取整拉长，必须按单一 deadline 快速退出
	toCtx, toCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer toCancel()
	start := time.Now()
	toOut := auth.AuthenticateOnce(toCtx, target, strategy.Credential{Username: "sa", Password: "bad"})
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("sub-second timeout was inflated or blocked: %v", elapsed)
	}
	if toOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout code, got %+v", toOut.Result)
	}

	// 2. Prelogin 阻塞期间主动取消立刻返回 canceled
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start = time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "sa", Password: "bad"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}

	// 3. 并发调用无 race
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
			defer cancel()
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "sa", Password: "bad"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout code, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}

func dsnHasTrustServerCertificate(dsn string) bool {
	return slices.Contains(parseDSNQuery(dsn)["TrustServerCertificate"], "true")
}

func extractDSNQueryValue(t *testing.T, dsn string, key string) string {
	t.Helper()
	return parseDSNQuery(dsn).Get(key)
}

func parseDSNQuery(dsn string) url.Values {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return url.Values{}
	}
	return parsed.Query()
}
