package rdp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sergei-bronnikov/grdp/protocol/x224"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeRDPSession struct {
	onClose func()
	onReady func()
	onError func(error)
	connect func(*fakeRDPSession) error
}

func (s *fakeRDPSession) OnClose(fn func())              { s.onClose = fn }
func (s *fakeRDPSession) OnReady(fn func())              { s.onReady = fn }
func (s *fakeRDPSession) OnError(fn func(error))         { s.onError = fn }
func (s *fakeRDPSession) SetRequestedProtocol(uint32)    {}
func (s *fakeRDPSession) Close() error                   { return nil }
func (s *fakeRDPSession) emitClose()                     { if s.onClose != nil { s.onClose() } }
func (s *fakeRDPSession) Connect() error {
	if s.connect != nil {
		return s.connect(s)
	}
	return nil
}

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 3389, Protocol: "rdp",
	}, strategy.Credential{Username: "alice", Password: "secret"})
	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsAuthenticationFailure(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return errors.New("authentication failed")
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 3389, Protocol: "rdp",
	}, strategy.Credential{Username: "alice", Password: "wrong"})
	if out.Result.Success || out.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication code, got %+v", out.Result)
	}
}

func TestRDPFallbackAndStopOnTimeoutOrCancel(t *testing.T) {
	originalAttempts := transportAttempts
	originalLogin := loginRDP
	t.Cleanup(func() {
		transportAttempts = originalAttempts
		loginRDP = originalLogin
	})

	transportAttempts = func(context.Context, strategy.Target) ([]transportAttempt, error) {
		return []transportAttempt{
			{mode: transportModeHybrid, protocol: x224.PROTOCOL_HYBRID},
			{mode: transportModeTLS, protocol: x224.PROTOCOL_SSL},
			{mode: transportModeRDP, protocol: x224.PROTOCOL_RDP},
		}, nil
	}

	var modes []transportMode
	loginRDP = func(_ context.Context, _ strategy.Target, cred strategy.Credential, attempt transportAttempt) error {
		modes = append(modes, attempt.mode)
		if attempt.mode == transportModeHybrid {
			return errNegotiationClosed
		}
		if attempt.mode == transportModeTLS && cred.Password == "correct" {
			return nil
		}
		return errors.New("authentication failed")
	}

	out := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 3389, Protocol: "rdp",
	}, strategy.Credential{Username: "alice", Password: "correct"})
	if !out.Result.Success || len(modes) != 2 || modes[0] != transportModeHybrid || modes[1] != transportModeTLS {
		t.Fatalf("unexpected fallback result=%+v modes=%v", out.Result, modes)
	}

	// 超时错误不得继续回退下一个传输模式
	modes = nil
	loginRDP = func(_ context.Context, _ strategy.Target, _ strategy.Credential, attempt transportAttempt) error {
		modes = append(modes, attempt.mode)
		return context.DeadlineExceeded
	}
	toOut := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 3389, Protocol: "rdp",
	}, strategy.Credential{Username: "alice", Password: "correct"})
	if toOut.Result.ErrorCode != result.ErrorCodeTimeout || len(modes) != 1 {
		t.Fatalf("expected immediate stop on timeout, got %+v modes=%v", toOut.Result, modes)
	}
}

func TestDefaultLoginRDPReturnsPromptlyWhenNegotiationCloses(t *testing.T) {
	originalOpen := openRDPSession
	t.Cleanup(func() { openRDPSession = originalOpen })
	openRDPSession = func(context.Context, strategy.Target, strategy.Credential) (rdpSession, error) {
		return &fakeRDPSession{
			connect: func(s *fakeRDPSession) error {
				s.emitClose()
				return nil
			},
		}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := defaultLoginRDP(ctx, strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 3389, Protocol: "rdp"}, strategy.Credential{Username: "alice", Password: "secret"}, transportAttempt{mode: transportModeHybrid, protocol: x224.PROTOCOL_HYBRID})
	if err == nil || time.Since(start) >= 200*time.Millisecond {
		t.Fatalf("expected prompt close error, got err=%v elapsed=%v", err, time.Since(start))
	}
	if got := classifyRDPFailure(err); got != result.ErrorCodeConnection {
		t.Fatalf("expected connection classification, got %q", got)
	}
}

func TestRDPAuthenticatorSilentNegotiationCancelAndConcurrency(t *testing.T) {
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
	auth := NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "rdp"}

	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "alice", Password: "secret"})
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
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "alice", Password: "secret"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout code, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}
