package postgresql_test

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	postgresqlprobe "github.com/yrighc/gomap/internal/secprobe/postgresql"
	"github.com/yrighc/gomap/internal/secprobe/testutil"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := postgresqlprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 5432, Protocol: "postgresql",
	}, strategy.Credential{Username: "gomap", Password: "gomap-pass"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsFailuresToStandardCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want result.ErrorCode
	}{
		{name: "authentication", err: errors.New(`pq: password authentication failed for user "gomap"`), want: result.ErrorCodeAuthentication},
		{name: "timeout", err: context.DeadlineExceeded, want: result.ErrorCodeTimeout},
		{name: "canceled", err: context.Canceled, want: result.ErrorCodeCanceled},
		{name: "connection", err: errors.New("dial tcp 127.0.0.1:5432: connect: connection refused"), want: result.ErrorCodeConnection},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := postgresqlprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
				return tt.err
			})
			out := auth.AuthenticateOnce(context.Background(), strategy.Target{
				Host: "demo", IP: "127.0.0.1", Port: 5432, Protocol: "postgresql",
			}, strategy.Credential{Username: "gomap", Password: "wrong"})
			if out.Result.ErrorCode != tt.want {
				t.Fatalf("expected %q, got %+v", tt.want, out)
			}
		})
	}
}

func TestPostgreSQLAuthenticatorSilentStartupCancelTimeoutAndConcurrency(t *testing.T) {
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
				_, _ = conn.Read(buf) // 读走 startup 包后保持静默
				<-hold
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := postgresqlprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "postgresql"}

	// 1. 亚秒级超时不能被 connect_timeout 秒级取整放宽到 1s
	toCtx, toCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer toCancel()
	start := time.Now()
	toOut := auth.AuthenticateOnce(toCtx, target, strategy.Credential{Username: "postgres", Password: "bad"})
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("sub-second timeout was inflated or blocked: %v", elapsed)
	}
	if toOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout code, got %+v", toOut.Result)
	}

	// 2. startup 阶段阻塞时主动取消立刻返回 canceled
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start = time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "postgres", Password: "bad"})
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
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "postgres", Password: "bad"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout code, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}

func TestPostgreSQLAuthenticatorIntegration(t *testing.T) {
	container := testutil.StartPostgreSQL(t, testutil.PostgreSQLConfig{
		Database: "gomap",
		Username: "gomap",
		Password: "pa ss",
	})

	auth := postgresqlprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: container.Host, IP: container.Host, Port: container.Port, Protocol: "postgresql"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wrong := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "gomap", Password: "wrong-pass"})
	if wrong.Result.Success || wrong.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected auth failure, got %+v", wrong.Result)
	}
	ok := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "gomap", Password: "pa ss"})
	if !ok.Result.Success {
		t.Fatalf("expected postgresql success, got %+v", ok.Result)
	}
}
