package oracle

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeOracleDB struct {
	pingErr error
	closed  bool
}

func (db *fakeOracleDB) PingContext(context.Context) error { return db.pingErr }
func (db *fakeOracleDB) Close() error {
	db.closed = true
	return nil
}

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 1521, Protocol: "oracle",
	}, strategy.Credential{Username: "system", Password: "oracle"})
	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsFailures(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want result.ErrorCode
	}{
		{name: "authentication", err: errors.New("ORA-01017: invalid username/password; logon denied"), want: result.ErrorCodeAuthentication},
		{name: "connection", err: errors.New("ORA-12514: service not known"), want: result.ErrorCodeConnection},
		{name: "timeout", err: context.DeadlineExceeded, want: result.ErrorCodeTimeout},
		{name: "canceled", err: context.Canceled, want: result.ErrorCodeCanceled},
		{name: "insufficient confirmation", err: errors.New("oracle returned unexpected state"), want: result.ErrorCodeInsufficientConfirmation},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
				return tt.err
			})
			out := auth.AuthenticateOnce(context.Background(), strategy.Target{
				Host: "demo", IP: "127.0.0.1", Port: 1521, Protocol: "oracle",
			}, strategy.Credential{Username: "system", Password: "wrong"})
			if out.Result.ErrorCode != tt.want {
				t.Fatalf("expected %q, got %+v", tt.want, out.Result)
			}
		})
	}
}

func TestOracleAuthenticatorTriesKnownServiceNamesAndSharesBudget(t *testing.T) {
	originalOpen := openOracle
	t.Cleanup(func() { openOracle = originalOpen })

	var attempts []string
	openOracle = func(_ context.Context, dsn string) (oracleDB, error) {
		attempts = append(attempts, dsn)
		if len(attempts) < 3 {
			return &fakeOracleDB{pingErr: errors.New("ORA-12514: service not known")}, nil
		}
		return &fakeOracleDB{}, nil
	}

	out := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 1521, Protocol: "oracle",
	}, strategy.Credential{Username: "system", Password: "oracle"})

	if !out.Result.Success || len(attempts) != 3 {
		t.Fatalf("expected 3 attempts and success, got out=%+v attempts=%d", out.Result, len(attempts))
	}
	assertOracleServiceNames(t, attempts, []string{"XEPDB1", "ORCLPDB1", "XE"})

	// 认证错误应立即停止，不继续尝试下一个 service name
	attempts = nil
	openOracle = func(_ context.Context, dsn string) (oracleDB, error) {
		attempts = append(attempts, dsn)
		return &fakeOracleDB{pingErr: errors.New("ORA-01017: invalid username/password; logon denied")}, nil
	}
	authErrOut := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 1521, Protocol: "oracle",
	}, strategy.Credential{Username: "system", Password: "wrong"})
	if authErrOut.Result.ErrorCode != result.ErrorCodeAuthentication || len(attempts) != 1 {
		t.Fatalf("expected stop on auth failure after 1 attempt, got out=%+v len=%d", authErrOut.Result, len(attempts))
	}
}

func TestOracleAuthenticatorSilentHandshakeCancelTimeoutAndConcurrency(t *testing.T) {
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
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				<-hold
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "oracle"}

	// 1. 亚秒级超时不能被 5s 兜底放大
	toCtx, toCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer toCancel()
	start := time.Now()
	toOut := auth.AuthenticateOnce(toCtx, target, strategy.Credential{Username: "system", Password: "bad"})
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("sub-second timeout was inflated or blocked: %v", elapsed)
	}
	if toOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout code, got %+v", toOut.Result)
	}

	// 2. 主动取消立刻中止并返回 canceled
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start = time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "system", Password: "bad"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}

	// 3. 并发调用使用独立 connector，不得触发全局 OracleDriver data race
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
			defer cancel()
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "system", Password: "bad"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout code, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}

func assertOracleServiceNames(t *testing.T, attempts []string, want []string) {
	t.Helper()
	got := make([]string, 0, len(attempts))
	for _, rawDSN := range attempts {
		parsed, err := url.Parse(rawDSN)
		if err != nil {
			t.Fatalf("parse dsn %q: %v", rawDSN, err)
		}
		got = append(got, strings.TrimPrefix(parsed.Path, "/"))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("expected service names %v, got %v", want, got)
	}
}
