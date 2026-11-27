package ssh_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	sshprobe "github.com/yrighc/gomap/internal/secprobe/ssh"
	"github.com/yrighc/gomap/internal/secprobe/testutil"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
	gssh "golang.org/x/crypto/ssh"
)

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := sshprobe.NewAuthenticator(func(network, addr string, config *gssh.ClientConfig) (*gssh.Client, error) {
		if network != "tcp" {
			t.Fatalf("network = %q, want tcp", network)
		}
		if addr != net.JoinHostPort("127.0.0.1", "22") {
			t.Fatalf("addr = %q, want 127.0.0.1:22", addr)
		}
		if config.User != "root" {
			t.Fatalf("user = %q, want root", config.User)
		}
		return nil, nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host:     "demo",
		IP:       "127.0.0.1",
		Port:     22,
		Protocol: "ssh",
	}, strategy.Credential{Username: "root", Password: "password"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOncePropagatesContextDeadlineToDialTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	auth := sshprobe.NewAuthenticator(func(_ string, _ string, config *gssh.ClientConfig) (*gssh.Client, error) {
		if config.Timeout <= 0 {
			t.Fatalf("expected positive ssh timeout, got %v", config.Timeout)
		}
		return nil, nil
	})

	out := auth.AuthenticateOnce(ctx, strategy.Target{
		Host:     "demo",
		IP:       "127.0.0.1",
		Port:     22,
		Protocol: "ssh",
	}, strategy.Credential{Username: "root", Password: "password"})

	if !out.Result.Success {
		t.Fatalf("expected success, got %+v", out)
	}
}

func TestAuthenticatorHandlesSilentBannerTimeoutAndCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				<-hold
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := sshprobe.NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "ssh"}

	// 1. 建连成功但 banner 阶段静默，必须在短 deadline 内退出
	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer timeoutCancel()
	start := time.Now()
	timeoutOut := auth.AuthenticateOnce(timeoutCtx, target, strategy.Credential{Username: "root", Password: "bad"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("silent banner timeout took too long: %v", elapsed)
	}
	if timeoutOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout code, got %+v", timeoutOut.Result)
	}

	// 2. 主动取消必须立刻关闭连接并还原 canceled
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start = time.Now()
	cancelOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "root", Password: "bad"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("active cancel took too long: %v", elapsed)
	}
	if cancelOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", cancelOut.Result)
	}
}

func TestAuthenticatorHandlesHalfBannerAndLocalSSHAuthConcurrency(t *testing.T) {
	// 半包 banner 阻塞同样必须在超时时返回
	halfLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen half: %v", err)
	}
	defer func() { _ = halfLn.Close() }()
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			conn, acceptErr := halfLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte("SSH-2.0-Partial"))
				<-hold
			}(conn)
		}
	}()
	halfHost, halfPortStr, _ := net.SplitHostPort(halfLn.Addr().String())
	halfPort, _ := strconv.Atoi(halfPortStr)
	auth := sshprobe.NewAuthenticator(nil)

	halfCtx, halfCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer halfCancel()
	halfOut := auth.AuthenticateOnce(halfCtx, strategy.Target{Host: halfHost, IP: halfHost, Port: halfPort, Protocol: "ssh"}, strategy.Credential{Username: "u", Password: "p"})
	if halfOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout on half banner, got %+v", halfOut.Result)
	}

	// 本地真实 SSH 服务端并发认证与密码分类
	port, closeSrv := startLocalSSHServer(t, "alice", "s3cr3t")
	defer closeSrv()

	target := strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: "ssh"}
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			pass := "wrong"
			if idx == 2 {
				pass = "s3cr3t"
			}
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "alice", Password: pass})
			if idx == 2 {
				if !got.Result.Success {
					errs <- "expected success for valid password: " + got.Result.Error
				}
				return
			}
			if got.Result.Success || got.Result.ErrorCode != result.ErrorCodeAuthentication {
				errs <- "expected authentication code for wrong password, got: " + string(got.Result.ErrorCode) + " / " + got.Result.Error
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

func startLocalSSHServer(t *testing.T, wantUser, wantPass string) (int, func()) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	signer, err := gssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	cfg := &gssh.ServerConfig{
		PasswordCallback: func(c gssh.ConnMetadata, pass []byte) (*gssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return nil, nil
			}
			return nil, context.Canceled // triggers normal SSH auth failure on server side
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sConn, chans, reqs, handshakeErr := gssh.NewServerConn(c, cfg)
				if handshakeErr != nil {
					return
				}
				go gssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(gssh.Prohibited, "disabled")
				}
				_ = sConn.Close()
			}(conn)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return port, func() { _ = ln.Close() }
}

func TestSSHAuthenticatorFindsValidAndClassifiesWrongIntegration(t *testing.T) {
	container := testutil.StartLinuxServer(t, testutil.LinuxServerConfig{
		Username: "test",
		Password: "test",
		Services: []string{"ssh"},
	})

	auth := sshprobe.NewAuthenticator(nil)
	target := strategy.Target{
		Host:     container.Host,
		IP:       container.Host,
		Port:     container.MappedPort("2222/tcp"),
		Protocol: "ssh",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wrong := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "test", Password: "bad"})
	if wrong.Result.Success || wrong.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication error, got %+v", wrong.Result)
	}
	ok := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "test", Password: "test"})
	if !ok.Result.Success {
		t.Fatalf("expected ssh success, got %+v", ok.Result)
	}
}
