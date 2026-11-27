package strategy

import (
	"reflect"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/metadata"
)

func TestCompileCapabilities(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		spec metadata.Capabilities
		in   CompileInput
		want []Capability
	}{
		{
			name: "unauthorized comes before credential when both enabled",
			spec: metadata.Capabilities{Credential: true, Unauthorized: true},
			in:   CompileInput{EnableUnauthorized: true},
			want: []Capability{CapabilityUnauthorized, CapabilityCredential},
		},
		{
			name: "unauthorized stays disabled by runtime gate",
			spec: metadata.Capabilities{Credential: true, Unauthorized: true},
			in:   CompileInput{EnableUnauthorized: false},
			want: []Capability{CapabilityCredential},
		},
		{
			name: "unsupported unauthorized is skipped",
			spec: metadata.Capabilities{Credential: true, Unauthorized: false},
			in:   CompileInput{EnableUnauthorized: true},
			want: []Capability{CapabilityCredential},
		},
		{
			name: "unauthorized only plan omits credential",
			spec: metadata.Capabilities{Credential: false, Unauthorized: true},
			in:   CompileInput{EnableUnauthorized: true},
			want: []Capability{CapabilityUnauthorized},
		},
		{
			name: "no supported capabilities yields empty plan",
			spec: metadata.Capabilities{},
			in:   CompileInput{EnableUnauthorized: true},
			want: []Capability{},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spec := testSpec()
			spec.Capabilities = tt.spec

			plan := Compile(spec, tt.in)
			if !reflect.DeepEqual(plan.Capabilities, tt.want) {
				t.Fatalf("capabilities = %v, want %v", plan.Capabilities, tt.want)
			}
		})
	}
}

func TestCompileEnrichmentPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		specSupports        bool
		runtimeEnabled      bool
		wantEnrichOnSuccess bool
	}{
		{name: "enabled when both allow", specSupports: true, runtimeEnabled: true, wantEnrichOnSuccess: true},
		{name: "runtime disable", specSupports: true, runtimeEnabled: false, wantEnrichOnSuccess: false},
		{name: "unsupported", specSupports: false, runtimeEnabled: true, wantEnrichOnSuccess: false},
		{name: "disabled everywhere", specSupports: false, runtimeEnabled: false, wantEnrichOnSuccess: false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			spec := testSpec()
			spec.Capabilities.Enrichment = tt.specSupports
			plan := Compile(spec, CompileInput{EnableEnrichment: tt.runtimeEnabled})
			if plan.Results.EnrichOnSuccess != tt.wantEnrichOnSuccess {
				t.Fatalf("EnrichOnSuccess = %v, want %v", plan.Results.EnrichOnSuccess, tt.wantEnrichOnSuccess)
			}
		})
	}
}

func TestCompileExecutionPolicyAndPerTargetOverride(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		lockout     string
		override    int
		timeout     time.Duration
		wantConc    int
		wantTimeout time.Duration
	}{
		{name: "high lockout", lockout: "high", timeout: 80 * time.Millisecond, wantConc: 1, wantTimeout: 80 * time.Millisecond},
		{name: "medium lockout", lockout: "medium", timeout: 1500 * time.Millisecond, wantConc: 3, wantTimeout: 1500 * time.Millisecond},
		{name: "low lockout", lockout: "low", timeout: 2 * time.Second, wantConc: 10, wantTimeout: 2 * time.Second},
		{name: "unknown lockout conservative", lockout: "unexpected", timeout: 0, wantConc: 1, wantTimeout: 0},
		{name: "empty lockout conservative", lockout: "", timeout: 250 * time.Millisecond, wantConc: 1, wantTimeout: 250 * time.Millisecond},
		{name: "explicit override high", lockout: "high", override: 3, timeout: 500 * time.Millisecond, wantConc: 3, wantTimeout: 500 * time.Millisecond},
		{name: "explicit override low", lockout: "low", override: 2, timeout: time.Second, wantConc: 2, wantTimeout: time.Second},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spec := testSpec()
			spec.PolicyTags.LockoutRisk = tt.lockout

			plan := Compile(spec, CompileInput{
				PerTargetConcurrency: tt.override,
				Timeout:              tt.timeout,
			})
			if plan.Execution.ConcurrencyScope != ConcurrencyScopePerTarget {
				t.Fatalf("ConcurrencyScope = %q, want %q", plan.Execution.ConcurrencyScope, ConcurrencyScopePerTarget)
			}
			if plan.Execution.ConcurrencyValue != tt.wantConc {
				t.Fatalf("ConcurrencyValue = %d, want %d", plan.Execution.ConcurrencyValue, tt.wantConc)
			}
			if plan.Execution.Timeout != tt.wantTimeout {
				t.Fatalf("Timeout = %v, want %v", plan.Execution.Timeout, tt.wantTimeout)
			}
		})
	}
}

func TestTargetServiceKeyNormalization(t *testing.T) {
	t.Parallel()

	k1 := TargetServiceKey(Target{Host: "demo.example.com", IP: "2001:0db8::1", Port: 22, Protocol: "SSH"})
	k2 := TargetServiceKey(Target{Host: "other.example.com", IP: "[2001:db8::1]", Port: 22, Protocol: "ssh"})
	if k1 != k2 {
		t.Fatalf("expected canonical IPv6 target key match, got %q vs %q", k1, k2)
	}

	kHost1 := TargetServiceKey(Target{Host: "Example.COM", Port: 3306, Protocol: "mysql"})
	kHost2 := TargetServiceKey(Target{Host: "example.com", Port: 3306, Protocol: "MYSQL"})
	if kHost1 != kHost2 {
		t.Fatalf("expected canonical hostname target key match, got %q vs %q", kHost1, kHost2)
	}

	kOtherPort := TargetServiceKey(Target{Host: "example.com", Port: 3307, Protocol: "mysql"})
	kOtherProto := TargetServiceKey(Target{Host: "example.com", Port: 3306, Protocol: "redis"})
	if kHost1 == kOtherPort || kHost1 == kOtherProto {
		t.Fatalf("different port or protocol must not collide: base=%q port=%q proto=%q", kHost1, kOtherPort, kOtherProto)
	}
}

func TestCompileCredentialSourceSelection(t *testing.T) {
	t.Parallel()

	inline := []Credential{
		{Username: "root", Password: "root"},
		{Username: "admin", Password: "admin"},
	}
	inlineWithDuplicate := []Credential{
		{Username: "root", Password: "root"},
		{Username: "root", Password: "root"},
		{Username: "admin", Password: "admin"},
	}

	tests := []struct {
		name       string
		in         CompileInput
		wantSource CredentialSource
		wantInline int
	}{
		{name: "inline", in: CompileInput{Credentials: inline}, wantSource: CredentialSourceInline, wantInline: 2},
		{name: "inline dedupe", in: CompileInput{Credentials: inlineWithDuplicate}, wantSource: CredentialSourceInline, wantInline: 2},
		{name: "builtin", in: CompileInput{}, wantSource: CredentialSourceBuiltin},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			plan := Compile(testSpec(), tt.in)
			if plan.Credentials.Source != tt.wantSource || plan.Credentials.InlineCount != tt.wantInline {
				t.Fatalf("got source=%q count=%d, want %q/%d", plan.Credentials.Source, plan.Credentials.InlineCount, tt.wantSource, tt.wantInline)
			}
		})
	}
}

func TestCompileDoesNotFallbackMissingPasswordSourceToProtocolName(t *testing.T) {
	t.Parallel()
	spec := testSpec()
	spec.Dictionary.PasswordSource = ""
	plan := Compile(spec, CompileInput{})
	if len(plan.Credentials.Dictionaries) != 0 {
		t.Fatalf("Dictionaries = %v, want empty", plan.Credentials.Dictionaries)
	}
}

func TestCompileConsumesSNMPAndUnauthorizedMetadataFields(t *testing.T) {
	t.Parallel()

	snmpSpec := metadata.Spec{
		Name:         "snmp",
		Capabilities: metadata.Capabilities{Credential: true},
		PolicyTags:   metadata.PolicyTags{LockoutRisk: "low"},
		Dictionary: metadata.Dictionary{
			PasswordSource:     "snmp",
			AllowEmptyUsername: true,
			ExpansionProfile:   "static_basic",
		},
		Results: metadata.ResultProfile{CredentialSuccessType: "credential_valid", EvidenceProfile: "snmp_basic"},
	}
	plan := Compile(snmpSpec, CompileInput{Target: "demo", IP: "127.0.0.1", Port: 161, Timeout: 1500 * time.Millisecond})
	if plan.Execution.ConcurrencyValue != 10 || plan.Execution.Timeout != 1500*time.Millisecond {
		t.Fatalf("unexpected snmp execution policy: %+v", plan.Execution)
	}

	memSpec := metadata.Spec{
		Name:         "memcached",
		Capabilities: metadata.Capabilities{Unauthorized: true},
		PolicyTags:   metadata.PolicyTags{LockoutRisk: "low"},
		Results:      metadata.ResultProfile{UnauthorizedSuccessType: "unauthorized_access"},
	}
	memPlan := Compile(memSpec, CompileInput{Target: "demo", IP: "127.0.0.1", Port: 11211, EnableUnauthorized: true})
	if !reflect.DeepEqual(memPlan.Capabilities, []Capability{CapabilityUnauthorized}) {
		t.Fatalf("unexpected memcached capabilities: %v", memPlan.Capabilities)
	}
}

func testSpec() metadata.Spec {
	return metadata.Spec{
		Name:         "redis",
		Capabilities: metadata.Capabilities{Credential: true, Unauthorized: true, Enrichment: true},
		PolicyTags:   metadata.PolicyTags{LockoutRisk: "low"},
		Dictionary: metadata.Dictionary{
			PasswordSource:     "redis",
			AllowEmptyUsername: true,
			AllowEmptyPassword: true,
			ExpansionProfile:   "static_basic",
		},
		Results: metadata.ResultProfile{
			CredentialSuccessType:   "credential_valid",
			UnauthorizedSuccessType: "unauthorized_access",
			EvidenceProfile:         "redis_basic",
		},
	}
}
