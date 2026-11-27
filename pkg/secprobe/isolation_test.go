package secprobe

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/assetprobe"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func cloneIsolationInput[T any](t *testing.T, in T) T {
	t.Helper()
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBuildCandidatesAndRunPreserveCallerInputs(t *testing.T) {
	asset := &assetprobe.ScanResult{Target: "demo", ResolvedIP: "127.0.0.1", Protocol: assetprobe.ProtocolTCP, Ports: []assetprobe.PortResult{
		{Port: 6379, Open: true, Service: "redis/ssl", Version: "7", Banner: "redis", DNSNames: []string{"redis.local"}},
		{Port: 22, Open: true, Service: "ssh?", Banner: "SSH-2.0-test"},
		{Port: 21, Open: false, Service: "ftp"},
	}}
	opts := CredentialProbeOptions{Protocols: []string{"redis", "ssh"}, Credentials: []Credential{{Username: "user", Password: "wrong"}, {Username: "user", Password: "wrong"}, {Username: "user", Password: "right"}}, Concurrency: 3, PerTargetConcurrency: 2, Timeout: time.Second, StopOnSuccess: true}
	beforeAsset, beforeOpts := cloneIsolationInput(t, asset), cloneIsolationInput(t, opts)
	candidates := BuildCandidates(asset, opts)
	if len(candidates) != 2 || candidates[0].Port != 22 || candidates[1].Service != "redis" {
		t.Fatalf("unexpected candidates %+v", candidates)
	}
	beforeCandidates := cloneIsolationInput(t, candidates)
	reg := NewRegistry()
	auth := stubAtomicAuthenticator(func(_ context.Context, _ strategy.Target, c strategy.Credential) registrybridge.Attempt {
		if c.Password == "right" {
			return registrybridge.Attempt{Result: result.Attempt{Success: true, Username: c.Username, Password: c.Password}}
		}
		return registrybridge.Attempt{Result: result.Attempt{ErrorCode: result.ErrorCodeAuthentication}}
	})
	reg.RegisterAtomicCredential("ssh", auth)
	reg.RegisterAtomicCredential("redis", auth)
	for i := 0; i < 2; i++ {
		out := RunWithRegistry(context.Background(), reg, candidates, opts)
		if out.Meta.Succeeded != 2 {
			t.Fatalf("run %d: %+v", i, out)
		}
	}
	if !reflect.DeepEqual(asset, beforeAsset) || !reflect.DeepEqual(opts, beforeOpts) || !reflect.DeepEqual(candidates, beforeCandidates) {
		t.Fatal("BuildCandidates/RunWithRegistry mutated caller input")
	}
}

func TestScanPreservesServicesAndOptionsThroughRealRunner(t *testing.T) {
	req := ScanRequest{Target: "demo", ResolvedIP: "127.0.0.1", Concurrency: 2, PerTargetConcurrency: 1, Timeout: time.Second, Services: []ScanService{
		{Port: 6379, Service: "redis/ssl", Version: "7", Banner: "redis"},
		{Port: 9999, Service: "mystery", Banner: "unknown"},
		{Port: 22, Service: "ssh?", Banner: "SSH-2.0-test"},
	}}
	before := cloneIsolationInput(t, req)
	reg := NewRegistry()
	auth := stubAtomicAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{ErrorCode: result.ErrorCodeAuthentication}}
	})
	reg.RegisterAtomicCredential("redis", auth)
	reg.RegisterAtomicCredential("ssh", auth)
	restore := stubScanRunner(func(ctx context.Context, candidates []SecurityCandidate, opts CredentialProbeOptions) RunResult {
		opts.Credentials = []Credential{{Username: "u", Password: "p"}}
		return RunWithRegistry(ctx, reg, candidates, opts)
	})
	defer restore()
	got := Scan(context.Background(), req)
	if got.Error != "" || got.Meta.Attempted != 2 || got.Meta.Skipped != 1 {
		t.Fatalf("unexpected scan %+v", got)
	}
	if !reflect.DeepEqual(req, before) {
		t.Fatalf("Scan mutated request: before=%+v after=%+v", before, req)
	}
}

func TestRunClosesConnectionAndPreservesInputsAndDefaultTransport(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peerDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			peerDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = io.Copy(io.Discard, conn) // SSH waits for the server banner until timeout.
		peerDone <- err
	}()
	candidates := []SecurityCandidate{{Target: "demo", ResolvedIP: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Service: "ssh"}}
	opts := CredentialProbeOptions{Concurrency: 1, Timeout: 50 * time.Millisecond, Credentials: []Credential{{Username: "u", Password: "p"}}}
	beforeCandidates, beforeOpts := cloneIsolationInput(t, candidates), cloneIsolationInput(t, opts)
	transport := http.DefaultTransport
	got := Run(context.Background(), candidates, opts)
	if got.Meta.Attempted != 1 || got.Results[0].Status != StatusInterrupted || got.Results[0].ErrorCode != ErrorCodeTimeout {
		t.Fatalf("unexpected run %+v", got)
	}
	select {
	case err := <-peerDone:
		if err != nil {
			t.Fatalf("peer not cleanly closed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run left connection open")
	}
	if !reflect.DeepEqual(candidates, beforeCandidates) || !reflect.DeepEqual(opts, beforeOpts) {
		t.Fatal("Run mutated inputs")
	}
	if http.DefaultTransport != transport {
		t.Fatal("Run replaced shared HTTP transport")
	}
	// A subsequent independent local connection is unaffected by the completed Run.
	next, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := next.Accept()
		if err == nil {
			defer conn.Close()
			_, _ = conn.Write([]byte("ok"))
		}
	}()
	conn, err := net.DialTimeout("tcp", next.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil || string(response[:]) != "ok" {
		t.Fatalf("subsequent connection: %q %v", response, err)
	}
	<-done
}
