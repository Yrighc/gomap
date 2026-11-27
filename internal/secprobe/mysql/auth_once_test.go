package mysql_test

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	mysqlprobe "github.com/yrighc/gomap/internal/secprobe/mysql"
	"github.com/yrighc/gomap/internal/secprobe/testutil"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := mysqlprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 3306, Protocol: "mysql",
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
		{name: "authentication", err: errors.New("Error 1045 (28000): Access denied for user 'gomap'"), want: result.ErrorCodeAuthentication},
		{name: "timeout", err: context.DeadlineExceeded, want: result.ErrorCodeTimeout},
		{name: "canceled", err: context.Canceled, want: result.ErrorCodeCanceled},
		{name: "connection", err: errors.New("dial tcp 127.0.0.1:3306: connect: connection refused"), want: result.ErrorCodeConnection},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := mysqlprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
				return tt.err
			})
			out := auth.AuthenticateOnce(context.Background(), strategy.Target{
				Host: "demo", IP: "127.0.0.1", Port: 3306, Protocol: "mysql",
			}, strategy.Credential{Username: "gomap", Password: "wrong"})
			if out.Result.ErrorCode != tt.want {
				t.Fatalf("expected %q, got %+v", tt.want, out)
			}
		})
	}
}

func TestMySQLAuthenticatorSilentHandshakeCancelTimeoutAndConcurrency(t *testing.T) {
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
				<-hold
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := mysqlprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "mysql"}

	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "root", Password: "bad"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
			defer cancel()
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "root", Password: "bad"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout code, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}

func TestMySQLAuthenticatorIntegration(t *testing.T) {
	container := testutil.StartMySQL(t, testutil.MySQLConfig{
		Database: "gomap",
		Username: "gomap",
		Password: "gomap-pass",
	})

	auth := mysqlprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: container.Host, IP: container.Host, Port: container.Port, Protocol: "mysql"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wrong := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "gomap", Password: "wrong-pass"})
	if wrong.Result.Success || wrong.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected auth failure, got %+v", wrong.Result)
	}
	ok := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "gomap", Password: "gomap-pass"})
	if !ok.Result.Success {
		t.Fatalf("expected mysql success, got %+v", ok.Result)
	}
}
