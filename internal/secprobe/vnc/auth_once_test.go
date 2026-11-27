package vnc

import (
	"bytes"
	"context"
	"crypto/des"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 5900, Protocol: "vnc",
	}, strategy.Credential{Password: "secret"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsAuthenticationFailure(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return errors.New("authentication failed")
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 5900, Protocol: "vnc",
	}, strategy.Credential{Password: "wrong"})

	if out.Result.Success || out.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication code, got %+v", out.Result)
	}
}

func TestAuthenticatorFindsValidCredentialForRFB38AndRFB33(t *testing.T) {
	out38 := runAuthWithScript(t, vncServerScript{
		version:       "RFB 003.008\n",
		securityTypes: []byte{securityTypeVNCAuth},
		password:      "correct",
		authResult:    vncAuthOK,
	}, "correct")
	if !out38.Result.Success || out38.Result.Password != "correct" {
		t.Fatalf("expected vnc 3.8 success, got %+v", out38.Result)
	}

	out33 := runAuthWithScript(t, vncServerScript{
		version:        "RFB 003.003\n",
		securityType33: securityTypeVNCAuth,
		password:       "legacy",
		authResult:     vncAuthOK,
	}, "legacy")
	if !out33.Result.Success {
		t.Fatalf("expected vnc 3.3 success, got %+v", out33.Result)
	}
}

func TestAuthenticatorDoesNotTreatUnsupportedSecurityTypeAsSuccess(t *testing.T) {
	out := runAuthWithScript(t, vncServerScript{
		version:       "RFB 003.008\n",
		securityTypes: []byte{securityTypeNone},
	}, "irrelevant")
	if out.Result.Success || out.Result.ErrorCode != result.ErrorCodeInsufficientConfirmation {
		t.Fatalf("expected insufficient_confirmation, got %+v", out.Result)
	}
}

func TestAuthenticatorClassifiesAuthenticationAndCancel(t *testing.T) {
	failOut := runAuthWithScript(t, vncServerScript{
		version:       "RFB 003.008\n",
		securityTypes: []byte{securityTypeVNCAuth},
		password:      "correct",
		authResult:    vncAuthFailed,
		failureReason: "authentication failed",
	}, "bad")
	if failOut.Result.Success || failOut.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication error, got %+v", failOut.Result)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledOut := NewAuthenticator(nil).AuthenticateOnce(ctx, strategy.Target{
		Host: "vnc.local", IP: "127.0.0.1", Port: 5900, Protocol: "vnc",
	}, strategy.Credential{Password: "secret"})
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}
}

func TestVNCAuthenticatorConcurrencyAndCancelCleanup(t *testing.T) {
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
				runVNCServer(conn, vncServerScript{
					version:       "RFB 003.008\n",
					securityTypes: []byte{securityTypeVNCAuth},
					password:      "secret",
					authResult:    vncAuthOK,
				})
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "vnc"}

	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			pass := "wrong"
			if idx == 2 {
				pass = "secret"
			}
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Password: pass})
			if idx == 2 {
				if !got.Result.Success {
					errs <- "expected success: " + got.Result.Error
				}
				return
			}
			if got.Result.Success || got.Result.ErrorCode != result.ErrorCodeAuthentication {
				errs <- "expected auth error, got: " + string(got.Result.ErrorCode)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}

	// 阻塞在 RFB 阶段时主动取消，必须立刻退出并归还 canceled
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
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancelFn()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, strategy.Target{Host: sHost, IP: sHost, Port: sPort, Protocol: "vnc"}, strategy.Credential{Password: "x"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}
}

func TestReadSecuritySelectionRejectsUnsupportedType(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		_, err := readSecuritySelection(server, rfbVersion{major: 3, minor: 8})
		errCh <- err
	}()
	_, _ = client.Write([]byte{1, securityTypeNone})
	if err := <-errCh; err == nil || !strings.Contains(strings.ToLower(err.Error()), "no supported") {
		t.Fatalf("expected unsupported type error, got %v", err)
	}
}

func TestParseProtocolVersionSupports37(t *testing.T) {
	version, err := parseProtocolVersion([]byte("RFB 003.007\n"))
	if err != nil || version.major != 3 || version.minor != 7 {
		t.Fatalf("unexpected version %+v err=%v", version, err)
	}
}

type vncServerScript struct {
	version        string
	securityTypes  []byte
	securityType33 uint32
	password       string
	authResult     uint32
	failureReason  string
}

func runAuthWithScript(t *testing.T, script vncServerScript, password string) (out struct {
	Result result.Attempt
}) {
	t.Helper()
	originalDial := dialContext
	t.Cleanup(func() { dialContext = originalDial })
	dialContext = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			runVNCServer(server, script)
		}()
		return client, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := NewAuthenticator(nil).AuthenticateOnce(ctx, strategy.Target{
		Host: "vnc.local", IP: "127.0.0.1", Port: 5900, Protocol: "vnc",
	}, strategy.Credential{Password: password})
	out.Result = got.Result
	return out
}

func runVNCServer(conn net.Conn, script vncServerScript) {
	_, _ = conn.Write([]byte(script.version))
	clientVersion := make([]byte, len(script.version))
	if _, err := io.ReadFull(conn, clientVersion); err != nil {
		return
	}
	version, err := parseProtocolVersion(clientVersion)
	if err != nil {
		return
	}
	if version.minor == 3 {
		if script.securityType33 == 0 {
			script.securityType33 = securityTypeVNCAuth
		}
		if err := binary.Write(conn, binary.BigEndian, script.securityType33); err != nil {
			return
		}
	} else {
		if len(script.securityTypes) == 0 {
			script.securityTypes = []byte{securityTypeVNCAuth}
		}
		if _, err := conn.Write(append([]byte{byte(len(script.securityTypes))}, script.securityTypes...)); err != nil {
			return
		}
		selection := make([]byte, 1)
		if _, err := io.ReadFull(conn, selection); err != nil {
			return
		}
		if len(script.securityTypes) > 0 && selection[0] != script.securityTypes[0] {
			return
		}
	}
	switch {
	case version.minor == 3 && script.securityType33 != securityTypeVNCAuth:
		return
	case version.minor != 3 && (len(script.securityTypes) == 0 || script.securityTypes[0] != securityTypeVNCAuth):
		return
	}
	challenge := []byte("0123456789abcdef")
	if _, err := conn.Write(challenge); err != nil {
		return
	}
	response := make([]byte, len(challenge))
	if _, err := io.ReadFull(conn, response); err != nil {
		return
	}
	expected, err := encryptChallenge(script.password, challenge)
	if err != nil {
		return
	}
	if !bytes.Equal(response, expected) {
		script.authResult = vncAuthFailed
		if script.failureReason == "" {
			script.failureReason = "authentication failed"
		}
	}
	if err := binary.Write(conn, binary.BigEndian, script.authResult); err != nil {
		return
	}
	if script.authResult != vncAuthOK && version.minor >= 8 {
		_ = binary.Write(conn, binary.BigEndian, uint32(len(script.failureReason)))
		_, _ = conn.Write([]byte(script.failureReason))
	}
}

func encryptChallenge(password string, challenge []byte) ([]byte, error) {
	block, err := des.NewCipher(vncPasswordKey(password))
	if err != nil {
		return nil, err
	}
	crypted := make([]byte, len(challenge))
	block.Encrypt(crypted[:8], challenge[:8])
	block.Encrypt(crypted[8:], challenge[8:])
	return crypted, nil
}
