package telnet_test

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	telnetprobe "github.com/yrighc/gomap/internal/secprobe/telnet"
	"github.com/yrighc/gomap/internal/secprobe/testutil"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := telnetprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host:     "demo",
		IP:       "127.0.0.1",
		Port:     23,
		Protocol: "telnet",
	}, strategy.Credential{Username: "admin", Password: "admin"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsAuthenticationFailure(t *testing.T) {
	auth := telnetprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return errors.New("authentication failed")
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host:     "demo",
		IP:       "127.0.0.1",
		Port:     23,
		Protocol: "telnet",
	}, strategy.Credential{Username: "admin", Password: "wrong"})

	if out.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication code, got %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsCanceledFailure(t *testing.T) {
	auth := telnetprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return context.Canceled
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host:     "demo",
		IP:       "127.0.0.1",
		Port:     23,
		Protocol: "telnet",
	}, strategy.Credential{Username: "admin", Password: "admin"})

	if out.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", out)
	}
}

func TestTelnetAuthenticatorConcurrencyAndCancelCleanup(t *testing.T) {
	server := testutil.StartFakeTelnet(t, "admin", "admin")
	auth := telnetprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: server.Port, Protocol: "telnet"}

	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			pass := "wrong"
			if idx == 1 {
				pass = "admin"
			}
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "admin", Password: pass})
			if idx == 1 {
				if !got.Result.Success {
					errs <- "expected success: " + got.Result.Error
				}
				return
			}
			if got.Result.Success || got.Result.ErrorCode != result.ErrorCodeAuthentication {
				errs <- "expected authentication code, got: " + string(got.Result.ErrorCode)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}

	// 阻塞提示符时的主动取消必须在短时间内退出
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
	cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, strategy.Target{Host: host, IP: host, Port: port, Protocol: "telnet"}, strategy.Credential{Username: "u", Password: "p"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}
}
