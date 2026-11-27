package ftp_test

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

	ftpprobe "github.com/yrighc/gomap/internal/secprobe/ftp"
	"github.com/yrighc/gomap/internal/secprobe/testutil"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestFTPAuthenticatorAuthenticateOnce(t *testing.T) {
	auth := ftpprobe.NewAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) error {
		if cred.Username == "admin" && cred.Password == "admin" {
			return nil
		}
		return errors.New("530 Login incorrect")
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host:     "demo",
		IP:       "127.0.0.1",
		Port:     21,
		Protocol: "ftp",
	}, strategy.Credential{Username: "admin", Password: "admin"})

	if !out.Result.Success {
		t.Fatalf("expected success, got %+v", out)
	}
	if out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected finding type: %+v", out.Result)
	}
}

func TestFTPAuthenticatorAuthenticateOnceMapsFailures(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want result.ErrorCode
	}{
		{name: "authentication", err: errors.New("530 Login incorrect"), want: result.ErrorCodeAuthentication},
		{name: "connection", err: errors.New("dial tcp 127.0.0.1:21: connect: connection refused"), want: result.ErrorCodeConnection},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := ftpprobe.NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
				return tt.err
			})

			out := auth.AuthenticateOnce(context.Background(), strategy.Target{
				Host:     "demo",
				IP:       "127.0.0.1",
				Port:     21,
				Protocol: "ftp",
			}, strategy.Credential{Username: "admin", Password: "wrong"})

			if out.Result.ErrorCode != tt.want {
				t.Fatalf("expected %q, got %+v", tt.want, out)
			}
		})
	}
}

func TestFTPAuthenticatorConcurrencyAndCancelDuringLogin(t *testing.T) {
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
				r := bufio.NewReader(conn)
				_, _ = fmt.Fprint(conn, "220 fake ftp ready\r\n")
				var user string
				for {
					line, readErr := r.ReadString('\n')
					if readErr != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					upper := strings.ToUpper(cmd)
					switch {
					case strings.HasPrefix(upper, "USER "):
						user = strings.TrimSpace(cmd[5:])
						if user == "stall" {
							<-hold
							return
						}
						_, _ = fmt.Fprint(conn, "331 password required\r\n")
					case strings.HasPrefix(upper, "PASS "):
						pass := strings.TrimSpace(cmd[5:])
						if user == "admin" && pass == "secret" {
							_, _ = fmt.Fprint(conn, "230 logged in\r\n")
						} else {
							_, _ = fmt.Fprint(conn, "530 Login incorrect\r\n")
							return
						}
					case strings.HasPrefix(upper, "FEAT"):
						_, _ = fmt.Fprint(conn, "211-Features:\r\n211 End\r\n")
					case strings.HasPrefix(upper, "TYPE "), strings.HasPrefix(upper, "OPTS "):
						_, _ = fmt.Fprint(conn, "200 OK\r\n")
					case strings.HasPrefix(upper, "QUIT"):
						_, _ = fmt.Fprint(conn, "221 Bye\r\n")
						return
					default:
						_, _ = fmt.Fprint(conn, "502 unimplemented\r\n")
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := ftpprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "ftp"}

	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			pass := "wrong"
			if idx == 3 {
				pass = "secret"
			}
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "admin", Password: pass})
			if idx == 3 {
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

	// 验证 PASS/USER 阶段阻塞时，主动取消立刻中止并释放连接
	cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "stall", Password: "x"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel during FTP login took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}
}

func TestFTPAuthenticatorIntegration(t *testing.T) {
	container := testutil.StartLinuxServer(t, testutil.LinuxServerConfig{
		Username: "testftp",
		Password: "testftp",
		Services: []string{"ftp"},
	})

	auth := ftpprobe.NewAuthenticator(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out := auth.AuthenticateOnce(ctx, strategy.Target{
		Host:     container.Host,
		IP:       container.Host,
		Port:     container.MappedPort("21/tcp"),
		Protocol: "ftp",
	}, strategy.Credential{Username: "testftp", Password: "testftp"})
	if !out.Result.Success {
		t.Fatalf("expected ftp success, got %+v", out.Result)
	}
}
