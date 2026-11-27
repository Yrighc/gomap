package secprobe

import (
	"context"
	"testing"

	"github.com/yrighc/gomap/pkg/assetprobe"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestBuildCandidatesFiltersSupportedOpenPorts(t *testing.T) {
	res := &assetprobe.ScanResult{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Ports: []assetprobe.PortResult{
			{Port: 22, Open: true, Service: "ssh?"},
			{Port: 80, Open: true, Service: "http"},
			{Port: 6379, Open: true, Service: "redis/ssl"},
		},
	}
	candidates := BuildCandidates(res, CredentialProbeOptions{})
	if len(candidates) != 3 {
		t.Fatalf("expected 3 secprobe candidates, got %d", len(candidates))
	}
	if candidates[0].Service != "ssh" || candidates[1].Service != "zabbix" || candidates[2].Service != "redis" {
		t.Fatalf("unexpected services: %#v", candidates)
	}
}

func TestBuildCandidatesIncludesDefaultRegisteredCatalogProtocols(t *testing.T) {
	res := &assetprobe.ScanResult{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Ports: []assetprobe.PortResult{
			{Port: 22, Open: true, Service: "ssh"},
			{Port: 161, Open: true, Service: "snmp"},
			{Port: 445, Open: true, Service: "cifs"},
			{Port: 587, Open: true, Service: "smtp"},
			{Port: 1433, Open: true, Service: "mssql"},
			{Port: 1521, Open: true, Service: "oracle-tns"},
			{Port: 2181, Open: true, Service: "zookeeper"},
			{Port: 3389, Open: true, Service: "rdp"},
			{Port: 5672, Open: true, Service: "amqp"},
			{Port: 5900, Open: true, Service: "vnc"},
			{Port: 11211, Open: true, Service: "memcached"},
		},
	}

	candidates := BuildCandidates(res, CredentialProbeOptions{})
	if len(candidates) != 11 {
		t.Fatalf("expected registered default candidates, got %#v", candidates)
	}
	if candidates[0].Service != "ssh" || candidates[1].Service != "snmp" || candidates[2].Service != "smb" || candidates[3].Service != "smtp" || candidates[4].Service != "mssql" || candidates[5].Service != "oracle" || candidates[6].Service != "zookeeper" || candidates[7].Service != "rdp" || candidates[8].Service != "amqp" || candidates[9].Service != "vnc" || candidates[10].Service != "memcached" {
		t.Fatalf("unexpected candidate order: %#v", candidates)
	}
}

func TestBuildCandidatesDoesNotBroadenOracleAndSNMPBeyondDefaultPort(t *testing.T) {
	res := &assetprobe.ScanResult{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Ports: []assetprobe.PortResult{
			{Port: 1522, Open: true, Service: "oracle"},
			{Port: 162, Open: true, Service: "snmp"},
		},
	}
	if got := BuildCandidates(res, CredentialProbeOptions{}); len(got) != 0 {
		t.Fatalf("expected non-default oracle/snmp ports unsupported, got %#v", got)
	}
}

func TestNormalizeServiceNameRules(t *testing.T) {
	if got := NormalizeServiceName("oracle", 1521); got != "oracle" {
		t.Fatalf("expected oracle on 1521, got %q", got)
	}
	if got := NormalizeServiceName("oracle", 1522); got != "" {
		t.Fatalf("expected oracle on 1522 unsupported, got %q", got)
	}
	if got := NormalizeServiceName("snmp", 161); got != "snmp" {
		t.Fatalf("expected snmp on 161, got %q", got)
	}
	if got := NormalizeServiceName("snmp", 162); got != "" {
		t.Fatalf("expected snmp on 162 unsupported, got %q", got)
	}
	if got := NormalizeServiceName("", 5432); got != "postgresql" {
		t.Fatalf("expected postgresql port fallback, got %q", got)
	}
	if got := NormalizeServiceName("ssh/tls", 0); got != "" {
		t.Fatalf("expected ssh/tls without port unsupported, got %q", got)
	}
	for _, tc := range []struct {
		service string
		port    int
		want    string
	}{
		{"postgres", 0, "postgresql"},
		{"pgsql", 0, "postgresql"},
		{"mongo", 0, "mongodb"},
		{"redis/tls", 0, "redis"},
		{"redis/ssl", 0, "redis"},
		{"ssh/ssl", 0, "ssh"},
		{"mysql/ssl", 0, "mysql"},
		{"postgres/ssl", 0, "postgresql"},
		{"", 27017, "mongodb"},
	} {
		if got := NormalizeServiceName(tc.service, tc.port); got != tc.want {
			t.Fatalf("NormalizeServiceName(%q, %d) = %q, want %q", tc.service, tc.port, got, tc.want)
		}
	}
}

func TestRegisterAndLookupAtomicCredential(t *testing.T) {
	r := NewRegistry()
	r.RegisterAtomicCredential("ssh", stubAtomicCandidateAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
		return registrybridge.Attempt{}
	}))
	if _, ok := r.lookupAtomicCredential(SecurityCandidate{Service: "ssh", Port: 22}); !ok {
		t.Fatal("expected atomic ssh authenticator")
	}
}

func TestBuildCandidatesUsesRegistryLookupAndExplicitProtocolFallback(t *testing.T) {
	res := &assetprobe.ScanResult{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Ports: []assetprobe.PortResult{
			{Port: 10033, Open: true, Service: ""},
		},
	}

	candidates := BuildCandidates(res, CredentialProbeOptions{Protocols: []string{"ssh"}})
	if len(candidates) != 1 || candidates[0].Service != "ssh" || candidates[0].Port != 10033 {
		t.Fatalf("expected ssh candidate on 10033, got %#v", candidates)
	}

	r := NewRegistry()
	r.RegisterAtomicCredential("smb", stubAtomicCandidateAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{Success: true, FindingType: result.FindingTypeCredentialValid}}
	}))
	resCifs := &assetprobe.ScanResult{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Ports: []assetprobe.PortResult{
			{Port: 445, Open: true, Service: "cifs"},
		},
	}
	cifsCandidates := buildCandidatesWithRegistry(resCifs, CredentialProbeOptions{}, r)
	if len(cifsCandidates) != 1 || cifsCandidates[0].Service != "smb" {
		t.Fatalf("expected canonical smb candidate, got %#v", cifsCandidates)
	}
}

type stubAtomicCandidateAuthenticator func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt

func (f stubAtomicCandidateAuthenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	return f(ctx, target, cred)
}
