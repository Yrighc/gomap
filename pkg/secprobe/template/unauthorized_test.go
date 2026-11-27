package template

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func memcachedTestTemplate() UnauthorizedTemplate {
	return UnauthorizedTemplate{
		Name:      "memcached",
		Transport: "tcp",
		Request:   "stats\r\n",
		Matchers:  Matchers{Contains: []string{"STAT version ", "\r\nEND\r\n"}},
		Success: Success{
			FindingType: "unauthorized_access",
			Evidence:    "stats returned version without authentication",
		},
	}
}

func TestUnauthorizedTemplateCheckerMatchesMemcachedStatsResponse(t *testing.T) {
	checker := NewUnauthorizedChecker(memcachedTestTemplate(), func(context.Context, strategy.Target, string) (string, error) {
		return "STAT version 1.6.21\r\nEND\r\n", nil
	})

	out := checker.CheckUnauthorizedOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 11211, Protocol: "memcached",
	})

	if !out.Result.Success {
		t.Fatalf("expected success, got %+v", out)
	}
	if out.Result.FindingType != result.FindingTypeUnauthorizedAccess {
		t.Fatalf("unexpected finding type: %+v", out.Result)
	}
}

func TestUnauthorizedTemplateCheckerNonMatchingReplyIsCleanNegativeMiss(t *testing.T) {
	checker := NewUnauthorizedChecker(memcachedTestTemplate(), func(context.Context, strategy.Target, string) (string, error) {
		return "CLIENT_ERROR auth required\r\n", nil
	})

	out := checker.CheckUnauthorizedOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 11211, Protocol: "memcached",
	})

	if out.Result.Success {
		t.Fatalf("expected negative miss, got %+v", out)
	}
	if out.Result.ErrorCode != "" || out.Result.Error != "" {
		t.Fatalf("expected clean negative miss without error/code, got %+v", out.Result)
	}
}

func TestUnauthorizedTemplateCheckerRejectsUnsupportedTransport(t *testing.T) {
	checker := NewUnauthorizedChecker(UnauthorizedTemplate{Name: "bad", Transport: "udp"}, nil)
	out := checker.CheckUnauthorizedOnce(context.Background(), strategy.Target{Protocol: "bad"})
	if out.Result.ErrorCode != result.ErrorCodeInsufficientConfirmation {
		t.Fatalf("expected insufficient confirmation, got %+v", out.Result)
	}
}

func TestUnauthorizedTemplateCheckerTCPKeepAliveAndCancelCleanup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	serverStop := make(chan struct{})
	defer close(serverStop)

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				if _, writeErr := c.Write([]byte("STAT version 1.6.22\r\nEND\r\n")); writeErr != nil {
					return
				}
				<-serverStop
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	checker := NewUnauthorizedChecker(memcachedTestTemplate(), nil)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out := checker.CheckUnauthorizedOnce(ctx, strategy.Target{Host: host, IP: host, Port: port, Protocol: "memcached"})
	if !out.Result.Success {
		t.Fatalf("expected success even when server keeps tcp open, got %+v", out)
	}

	// 验证阻塞响应时的主动取消能立刻返回 canceled
	lnSilent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent: %v", err)
	}
	defer func() { _ = lnSilent.Close() }()
	go func() {
		for {
			conn, acceptErr := lnSilent.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				<-serverStop
			}(conn)
		}
	}()

	sHost, sPortStr, _ := net.SplitHostPort(lnSilent.Addr().String())
	sPort, _ := strconv.Atoi(sPortStr)
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancelFn()
	}()

	start := time.Now()
	canceledOut := checker.CheckUnauthorizedOnce(cancelCtx, strategy.Target{Host: sHost, IP: sHost, Port: sPort, Protocol: "memcached"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("expected fast cancel, took %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled error code, got %+v (err=%s)", canceledOut.Result, strings.TrimSpace(canceledOut.Result.Error))
	}
}

var _ registrybridge.UnauthorizedChecker = UnauthorizedChecker{}
