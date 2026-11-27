package smb

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeSession struct {
	mountFn func(string) error
	logoff  bool
}

func (s *fakeSession) Mount(share string) error {
	if s.mountFn != nil {
		return s.mountFn(share)
	}
	return nil
}

func (s *fakeSession) Logoff() error {
	s.logoff = true
	return nil
}

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 445, Protocol: "smb",
	}, strategy.Credential{Username: "guest", Password: "guest"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestSMBAuthenticatorMapsFailuresAndRejectsGuestNullSession(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return errors.New("STATUS_LOGON_FAILURE")
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 445, Protocol: "smb",
	}, strategy.Credential{Username: "guest", Password: "wrong"})
	if out.Result.Success || out.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication code, got %+v", out.Result)
	}

	originalDial := dialSMBSession
	t.Cleanup(func() { dialSMBSession = originalDial })
	dialSMBSession = func(context.Context, string, strategy.Credential) (smbSession, error) {
		return nil, errSMBGuestOrNullSession
	}
	guestOut := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 445, Protocol: "smb",
	}, strategy.Credential{Username: "guest"})
	if guestOut.Result.Success || guestOut.Result.ErrorCode != result.ErrorCodeInsufficientConfirmation {
		t.Fatalf("expected guest session rejected as insufficient_confirmation, got %+v", guestOut.Result)
	}
}

func TestDefaultDialSMBSessionMountsIPCAndPropagatesContext(t *testing.T) {
	originalOpen := openSMBConn
	t.Cleanup(func() { openSMBConn = originalOpen })

	var mountedShare string
	sess := &fakeSession{mountFn: func(share string) error {
		mountedShare = share
		return nil
	}}
	parentCtx := context.WithValue(context.Background(), struct{}{}, "marker")
	var capturedCtx context.Context
	openSMBConn = func(ctx context.Context, _ string, _ string, _ strategy.Credential) (smbSession, error) {
		capturedCtx = ctx
		return sess, nil
	}

	got, err := defaultDialSMBSession(parentCtx, "127.0.0.1:445", strategy.Credential{Username: "alice", Password: "secret"})
	if err != nil || got == nil || mountedShare != "IPC$" || capturedCtx != parentCtx {
		t.Fatalf("unexpected result: got=%v err=%v share=%q", got, err, mountedShare)
	}
	_ = got.Logoff()
	if !sess.logoff {
		t.Fatal("expected Logoff to be called")
	}
}

func TestSMBDialerRequiresMessageSigning(t *testing.T) {
	dialer := newSMBDialer(strategy.Credential{Username: `DOMAIN\alice`, Password: "secret"})
	if !dialer.Negotiator.RequireMessageSigning {
		t.Fatal("expected signing required")
	}
	initiator := dialer.Initiator.(*smb2.NTLMInitiator)
	if initiator.Domain != "DOMAIN" || initiator.User != "alice" || initiator.Password != "secret" {
		t.Fatalf("unexpected initiator: %+v", initiator)
	}
}

func TestSMBAuthenticatorSilentNegotiateCancelTimeoutAndConcurrency(t *testing.T) {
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
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "smb"}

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
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "alice", Password: "secret"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout code, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}
