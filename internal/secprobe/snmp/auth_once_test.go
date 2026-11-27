package snmp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeSNMPClient struct {
	connectErr error
	getErr     error
	closed     bool
}

func (c *fakeSNMPClient) Connect() error { return c.connectErr }

func (c *fakeSNMPClient) Get([]string) (string, error) {
	if c.getErr != nil {
		return "", c.getErr
	}
	return "Linux test-agent", nil
}

func (c *fakeSNMPClient) Close() error {
	c.closed = true
	return nil
}

func TestSNMPAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) error {
		if cred.Password != "public" {
			t.Fatalf("expected password field to carry community, got %+v", cred)
		}
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "router.local", IP: "127.0.0.1", Port: 161, Protocol: "snmp",
	}, strategy.Credential{Password: "public"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid || out.Result.Password != "public" {
		t.Fatalf("unexpected attempt: %+v", out)
	}
}

func TestSNMPAuthenticatorPropagatesContextDeadlineAndClassifiesFailures(t *testing.T) {
	originalOpen := openSNMP
	t.Cleanup(func() { openSNMP = originalOpen })

	var gotTimeout time.Duration
	openSNMP = func(_ context.Context, _ strategy.Target, _ string, timeout time.Duration) (snmpClient, error) {
		gotTimeout = timeout
		return &fakeSNMPClient{}, nil
	}

	deadline := time.Now().Add(12 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	out := NewAuthenticator(nil).AuthenticateOnce(ctx, strategy.Target{
		Host: "router.local", IP: "127.0.0.1", Port: 161, Protocol: "snmp",
	}, strategy.Credential{Password: "public"})
	if !out.Result.Success {
		t.Fatalf("expected success, got %+v", out)
	}
	if gotTimeout <= 10*time.Second || gotTimeout > 12*time.Second {
		t.Fatalf("expected timeout near remaining deadline, got %v", gotTimeout)
	}

	authFail := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return errors.New("authorizationError: community invalid")
	})
	failOut := authFail.AuthenticateOnce(context.Background(), strategy.Target{IP: "127.0.0.1", Port: 161, Protocol: "snmp"}, strategy.Credential{Password: "private"})
	if failOut.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication error code, got %+v", failOut.Result)
	}
}

func TestSNMPAuthenticatorSilentUDPCancelAndConcurrency(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = pc.Close() }()

	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	auth := NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "snmp"}

	// 1. 静默 UDP 端口在 5s deadline 下被主动取消，必须在 1s 内立刻返回 canceled
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Password: "public"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("UDP active cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}

	// 2. 并发执行多个 SNMP 请求无 data race
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
			defer cancel()
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Password: "public"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout on silent udp, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}

func TestValidateSNMPResponseAndContextPropagation(t *testing.T) {
	if err := validateSNMPResponse(&gosnmp.SnmpPacket{
		Error:     gosnmp.NoAccess,
		Variables: []gosnmp.SnmpPDU{{Name: sysDescrOID, Type: gosnmp.OctetString, Value: []byte("Linux")}},
	}, sysDescrOID); err == nil {
		t.Fatal("expected error status rejected")
	}
	if err := validateSNMPResponse(&gosnmp.SnmpPacket{
		Error:     gosnmp.NoError,
		Variables: []gosnmp.SnmpPDU{{Name: sysDescrOID, Type: gosnmp.NoSuchInstance}},
	}, sysDescrOID); err == nil {
		t.Fatal("expected non-readable varbind rejected")
	}
	if err := validateSNMPResponse(&gosnmp.SnmpPacket{
		Error:     gosnmp.NoError,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: []byte("other")}},
	}, sysDescrOID); err == nil {
		t.Fatal("expected unexpected oid rejected")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := openSNMP(ctx, strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 161, Protocol: "snmp"}, "public", time.Second)
	if err != nil {
		t.Fatalf("open snmp: %v", err)
	}
	if goClient := client.(*goSNMPClient); goClient.client.Context != ctx {
		t.Fatal("expected context propagated")
	}
}
