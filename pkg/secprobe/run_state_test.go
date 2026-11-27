package secprobe

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestRunWithRegistryMarksDisabledUnauthorizedAsSkipped(t *testing.T) {
	registry := NewRegistry()
	registry.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{Success: true, FindingType: result.FindingTypeUnauthorizedAccess}}
	}))

	out := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{})

	if len(out.Results) != 1 || out.Meta.Skipped != 1 {
		t.Fatalf("expected 1 skipped result, got %+v", out)
	}
	got := out.Results[0]
	if got.Status != StatusSkipped || got.Error != "unauthorized probe disabled" || got.ProbeKind != ProbeKindUnauthorized || got.FindingType != FindingTypeUnauthorizedAccess {
		t.Fatalf("unexpected disabled unauthorized result: %+v", got)
	}
}

func TestRunWithRegistryMarksUnsupportedProtocolAndSecureAliasMismatchAsSkipped(t *testing.T) {
	out := RunWithRegistry(context.Background(), NewRegistry(), []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 80, Service: "http",
	}}, CredentialProbeOptions{})
	if len(out.Results) != 1 || out.Results[0].Status != StatusSkipped || out.Results[0].Error != "unsupported protocol" {
		t.Fatalf("unexpected unsupported result: %+v", out)
	}

	aliasOut := RunWithRegistry(context.Background(), DefaultRegistry(), []SecurityCandidate{{
		Target: "mail.local", ResolvedIP: "127.0.0.1", Port: 143, Service: "imaps",
	}}, CredentialProbeOptions{})
	if len(aliasOut.Results) != 1 || aliasOut.Results[0].Status != StatusSkipped || aliasOut.Results[0].Error != "unsupported protocol" {
		t.Fatalf("expected secure alias mismatch skipped, got %+v", aliasOut)
	}
}

func TestRunWithRegistryMarksMissingCredentialsAsInterruptedWithErrorCode(t *testing.T) {
	registry := NewRegistry()
	registry.RegisterAtomicCredential("customsvc", stubAtomicAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
		return registrybridge.Attempt{}
	}))

	out := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 1234, Service: "customsvc",
	}}, CredentialProbeOptions{})

	if out.Meta.Failed != 1 || out.Meta.Skipped != 0 || len(out.Results) != 1 {
		t.Fatalf("expected missing credentials to fail, got %+v", out)
	}
	got := out.Results[0]
	if got.Status != StatusInterrupted || got.ErrorCode != ErrorCodeCredentials || got.Error == "" {
		t.Fatalf("expected StatusInterrupted + ErrorCodeCredentials, got %+v", got)
	}
}

func TestRunWithRegistryRejectsNegativePerTargetConcurrency(t *testing.T) {
	out := RunWithRegistry(context.Background(), DefaultRegistry(), []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 22, Service: "ssh",
	}}, CredentialProbeOptions{PerTargetConcurrency: -1})

	if out.Meta.Failed != 1 || out.Meta.Attempted != 0 || len(out.Results) != 1 {
		t.Fatalf("expected configuration failure without attempt, got %+v", out)
	}
	got := out.Results[0]
	if got.Status != StatusInterrupted || got.ErrorCode != ErrorCodeConfiguration {
		t.Fatalf("expected StatusInterrupted + ErrorCodeConfiguration, got %+v", got)
	}
}

func TestRunWithRegistryMarksMatchedCompletedAndInterruptedStates(t *testing.T) {
	registry := NewRegistry()
	registry.RegisterAtomicCredential("ssh", stubAtomicAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) registrybridge.Attempt {
		switch cred.Password {
		case "root":
			return registrybridge.Attempt{Result: result.Attempt{Success: true, Username: cred.Username, Password: cred.Password, Evidence: "ok", FindingType: result.FindingTypeCredentialValid}}
		case "wrong":
			return registrybridge.Attempt{Result: result.Attempt{Error: "authentication failed", ErrorCode: result.ErrorCodeAuthentication}}
		default:
			return registrybridge.Attempt{Result: result.Attempt{Error: "connection reset", ErrorCode: result.ErrorCodeConnection}}
		}
	}))

	matched := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 22, Service: "ssh",
	}}, CredentialProbeOptions{
		Timeout:       time.Second,
		StopOnSuccess: true,
		Credentials:   []Credential{{Username: "root", Password: "root"}},
	})
	if matched.Results[0].Status != StatusMatched || matched.Results[0].ErrorCode != "" || !matched.Results[0].Success {
		t.Fatalf("expected matched status, got %+v", matched.Results[0])
	}

	completed := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 22, Service: "ssh",
	}}, CredentialProbeOptions{
		Timeout:     time.Second,
		Credentials: []Credential{{Username: "root", Password: "wrong"}},
	})
	if completed.Results[0].Status != StatusCompleted || completed.Results[0].ErrorCode != "" || completed.Results[0].Success {
		t.Fatalf("expected completed negative miss, got %+v", completed.Results[0])
	}

	interrupted := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 22, Service: "ssh",
	}}, CredentialProbeOptions{
		Timeout:     time.Second,
		Credentials: []Credential{{Username: "root", Password: "boom"}},
	})
	if interrupted.Results[0].Status != StatusInterrupted || interrupted.Results[0].ErrorCode != ErrorCodeConnection {
		t.Fatalf("expected interrupted connection failure, got %+v", interrupted.Results[0])
	}
}

func TestRunResultJSONUsesNewContractWithoutLegacyExecutionFields(t *testing.T) {
	registry := NewRegistry()
	registry.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Success:     true,
			Evidence:    "INFO returned redis_version",
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}))

	out := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{EnableUnauthorized: true})

	data, err := out.ToJSON(true)
	if err != nil {
		t.Fatalf("ToJSON error = %v", err)
	}

	var got struct {
		Results []map[string]any
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("json.Unmarshal error = %v", err)
	}
	if len(got.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(got.Results))
	}
	row := got.Results[0]
	if row["Status"] != string(StatusMatched) {
		t.Fatalf("expected Status=%q in JSON, got %#v", StatusMatched, row["Status"])
	}
	if _, ok := row["ErrorCode"]; !ok {
		t.Fatalf("expected ErrorCode field in JSON: %s", string(data))
	}
	for _, hidden := range []string{"Stage", "SkipReason", "FailureReason", "Capabilities", "Risk"} {
		if _, exists := row[hidden]; exists {
			t.Fatalf("unexpected legacy field %q in JSON: %s", hidden, string(data))
		}
	}
}
