package redis_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	redisprobe "github.com/yrighc/gomap/internal/secprobe/redis"
	"github.com/yrighc/gomap/internal/secprobe/testutil"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := redisprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 6379, Protocol: "redis",
	}, strategy.Credential{Username: "default", Password: "gomap-pass"})
	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestUnauthorizedCheckerDistinguishesHitCleanMissAndFailures(t *testing.T) {
	hit := redisprobe.NewUnauthorizedChecker(func(context.Context, strategy.Target) error {
		return nil
	}).CheckUnauthorizedOnce(context.Background(), strategy.Target{IP: "127.0.0.1", Port: 6379, Protocol: "redis"})
	if !hit.Result.Success || hit.Result.FindingType != result.FindingTypeUnauthorizedAccess {
		t.Fatalf("expected hit, got %+v", hit.Result)
	}

	miss := redisprobe.NewUnauthorizedChecker(func(context.Context, strategy.Target) error {
		return errors.New("NOAUTH Authentication required.")
	}).CheckUnauthorizedOnce(context.Background(), strategy.Target{IP: "127.0.0.1", Port: 6379, Protocol: "redis"})
	if miss.Result.Success || miss.Result.ErrorCode != "" || miss.Result.Error != "" {
		t.Fatalf("expected clean negative miss on NOAUTH, got %+v", miss.Result)
	}

	incomplete := redisprobe.NewUnauthorizedChecker(func(context.Context, strategy.Target) error {
		return errors.New("INFO server response missing redis_version")
	}).CheckUnauthorizedOnce(context.Background(), strategy.Target{IP: "127.0.0.1", Port: 6379, Protocol: "redis"})
	if incomplete.Result.ErrorCode != result.ErrorCodeInsufficientConfirmation {
		t.Fatalf("expected insufficient_confirmation, got %+v", incomplete.Result)
	}
}

func TestRedisLocalConcurrencyAndActiveCancelForBothOperations(t *testing.T) {
	// 1. 真实 RESP 测试服务端验证并发认证 + 未授权拒绝(NOAUTH)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				authed := false
				for {
					cmd, parseErr := readRESPCommand(r)
					if parseErr != nil || len(cmd) == 0 {
						return
					}
					op := strings.ToUpper(cmd[0])
					switch op {
					case "HELLO":
						_, _ = fmt.Fprint(conn, "-ERR unknown command 'HELLO'\r\n")
					case "AUTH":
						pass := cmd[len(cmd)-1]
						if pass == "secret" {
							authed = true
							_, _ = fmt.Fprint(conn, "+OK\r\n")
						} else {
							_, _ = fmt.Fprint(conn, "-WRONGPASS invalid username-password pair\r\n")
						}
					case "CLIENT":
						_, _ = fmt.Fprint(conn, "+OK\r\n")
					case "PING":
						if authed {
							_, _ = fmt.Fprint(conn, "+PONG\r\n")
						} else {
							_, _ = fmt.Fprint(conn, "-NOAUTH Authentication required.\r\n")
						}
					default:
						_, _ = fmt.Fprint(conn, "-ERR unknown command\r\n")
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "redis"}

	unauth := redisprobe.NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(context.Background(), target)
	if unauth.Result.Success || unauth.Result.ErrorCode != "" {
		t.Fatalf("expected clean miss on NOAUTH redis, got %+v", unauth.Result)
	}

	auth := redisprobe.NewAuthenticator(nil)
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
				pass = "secret"
			}
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "default", Password: pass})
			if idx == 1 {
				if !got.Result.Success {
					errs <- "expected success: " + got.Result.Error
				}
				return
			}
			if got.Result.Success || got.Result.ErrorCode != result.ErrorCodeAuthentication {
				errs <- "expected auth error, got: " + string(got.Result.ErrorCode) + " / " + got.Result.Error
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}

	// 2. 静默端口对 credential 和 unauthorized 均能快速响应 cancel 且无内部重试拖延
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("silent listen: %v", err)
	}
	defer func() { _ = silentLn.Close() }()
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			c, aErr := silentLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				<-hold
			}(c)
		}
	}()
	sHost, sPortStr, _ := net.SplitHostPort(silentLn.Addr().String())
	sPort, _ := strconv.Atoi(sPortStr)
	silentTarget := strategy.Target{Host: sHost, IP: sHost, Port: sPort, Protocol: "redis"}

	for _, name := range []string{"auth", "unauth"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		go func() {
			time.Sleep(40 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		var code result.ErrorCode
		if name == "auth" {
			code = auth.AuthenticateOnce(ctx, silentTarget, strategy.Credential{Password: "x"}).Result.ErrorCode
		} else {
			code = redisprobe.NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(ctx, silentTarget).Result.ErrorCode
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("%s cancel took too long: %v", name, elapsed)
		}
		if code != result.ErrorCodeCanceled {
			t.Fatalf("%s expected canceled, got %q", name, code)
		}
	}

	// 验证单次超时不会触发内部 3 次重试
	toCtx, toCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer toCancel()
	start := time.Now()
	toOut := auth.AuthenticateOnce(toCtx, silentTarget, strategy.Credential{Password: "x"})
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("redis timeout took too long (internal retries?): %v", elapsed)
	}
	if toOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout code, got %+v", toOut.Result)
	}
}

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "*") {
		return strings.Fields(line), nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimSpace(hdr)
		if !strings.HasPrefix(hdr, "$") {
			return nil, errors.New("bad bulk header")
		}
		l, err := strconv.Atoi(hdr[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, l+2)
		if _, err := r.Read(buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf[:l]))
	}
	return out, nil
}

func TestRedisIntegration(t *testing.T) {
	container := testutil.StartRedis(t, testutil.RedisConfig{Password: "gomap-pass"})
	auth := redisprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: container.Host, IP: container.Host, Port: container.Port, Protocol: "redis"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	unauth := redisprobe.NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(ctx, target)
	if unauth.Result.Success || unauth.Result.ErrorCode != "" {
		t.Fatalf("expected clean miss for authed redis, got %+v", unauth.Result)
	}
	wrong := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "default", Password: "wrong-pass"})
	if wrong.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected auth error, got %+v", wrong.Result)
	}
	ok := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "default", Password: "gomap-pass"})
	if !ok.Result.Success {
		t.Fatalf("expected redis success, got %+v", ok.Result)
	}
}
