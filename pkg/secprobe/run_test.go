package secprobe

import (
	"context"
	"encoding/json"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yrighc/gomap/internal/secprobe/testutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestRunWithRegistryRoutesCandidateToUnauthorizedChecker(t *testing.T) {
	registry := NewRegistry()
	registry.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Success:     true,
			Evidence:    "INFO returned redis_version",
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}))

	out := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Port:       6379,
		Service:    "redis",
	}}, CredentialProbeOptions{
		EnableUnauthorized: true,
	})

	if len(out.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(out.Results))
	}
	want := SecurityResult{
		Target:      "demo",
		ResolvedIP:  "127.0.0.1",
		Port:        6379,
		Service:     "redis",
		ProbeKind:   ProbeKindUnauthorized,
		FindingType: FindingTypeUnauthorizedAccess,
		Status:      StatusMatched,
		Success:     true,
		Evidence:    "INFO returned redis_version",
	}
	if got := out.Results[0]; !reflect.DeepEqual(got, want) {
		t.Fatalf("expected unauthorized result %+v, got %+v", want, got)
	}
}

func TestRunWithRegistryCanceledUnauthorizedCandidateUsesUnauthorizedDefaults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	registry := NewRegistry()
	registry.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{}
	}))

	out := RunWithRegistry(ctx, registry, []SecurityCandidate{{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Port:       6379,
		Service:    "redis",
	}}, CredentialProbeOptions{
		EnableUnauthorized: true,
	})

	if len(out.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(out.Results))
	}
	got := out.Results[0]
	if got.ProbeKind != ProbeKindUnauthorized || got.FindingType != FindingTypeUnauthorizedAccess || got.Status != StatusCanceled || got.ErrorCode != ErrorCodeCanceled {
		t.Fatalf("unexpected canceled unauthorized result: %+v", got)
	}
}

func TestRunWithRegistryUnauthorizedPrecedenceAndCleanMissFallback(t *testing.T) {
	// 1. 未授权命中时跳过凭据尝试
	reg1 := NewRegistry()
	var credCalls atomic.Int32
	reg1.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Success:     true,
			Evidence:    "INFO returned redis_version",
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}))
	reg1.RegisterAtomicCredential("redis", stubAtomicAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
		credCalls.Add(1)
		return registrybridge.Attempt{Result: result.Attempt{Success: true}}
	}))

	out1 := RunWithRegistry(context.Background(), reg1, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{
		EnableUnauthorized: true,
		Credentials:        []Credential{{Username: "ignored", Password: "ignored"}},
	})
	if out1.Results[0].ProbeKind != ProbeKindUnauthorized || out1.Results[0].Status != StatusMatched || credCalls.Load() != 0 {
		t.Fatalf("expected unauthorized hit without credential calls, got %+v credCalls=%d", out1.Results[0], credCalls.Load())
	}

	// 2. 未授权正常未命中时进入凭据认证
	reg2 := NewRegistry()
	reg2.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{FindingType: result.FindingTypeUnauthorizedAccess}}
	}))
	reg2.RegisterAtomicCredential("redis", stubAtomicAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Success:     true,
			Username:    cred.Username,
			Password:    cred.Password,
			Evidence:    "atomic redis auth",
			FindingType: result.FindingTypeCredentialValid,
		}}
	}))

	out2 := RunWithRegistry(context.Background(), reg2, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{
		EnableUnauthorized: true,
		StopOnSuccess:      true,
		Credentials:        []Credential{{Username: "admin", Password: "admin"}},
	})
	if !out2.Results[0].Success || out2.Results[0].ProbeKind != ProbeKindCredential || out2.Results[0].Status != StatusMatched {
		t.Fatalf("expected credential match after clean unauth miss, got %+v", out2.Results[0])
	}

	// 3. 未授权检查失败(connection)不得掩盖并直接中断，不进入凭据阶段
	reg3 := NewRegistry()
	var credCalls3 atomic.Int32
	reg3.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:     "dial refused",
			ErrorCode: result.ErrorCodeConnection,
		}}
	}))
	reg3.RegisterAtomicCredential("redis", stubAtomicAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
		credCalls3.Add(1)
		return registrybridge.Attempt{}
	}))

	out3 := RunWithRegistry(context.Background(), reg3, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{
		EnableUnauthorized: true,
		Credentials:        []Credential{{Username: "admin", Password: "admin"}},
	})
	if out3.Results[0].Status != StatusInterrupted || out3.Results[0].ErrorCode != ErrorCodeConnection || credCalls3.Load() != 0 {
		t.Fatalf("expected interrupted without credential calls, got %+v credCalls=%d", out3.Results[0], credCalls3.Load())
	}
}

func TestRunWithRegistryEnforcesGlobalAndPerTargetConcurrencyAndOverride(t *testing.T) {
	// mysql metadata lockout_risk=medium -> 默认目标额度 K=3
	// ssh metadata lockout_risk=high -> 默认目标额度 K=1，显式 PerTargetConcurrency=3 可覆盖为 3
	var (
		mu             sync.Mutex
		inFlightByKey  = map[string]int{}
		maxByKey       = map[string]int{}
		mysqlReached   atomic.Int32
		sshOvReached   atomic.Int32
	)
	mysqlBarrier := make(chan struct{})
	sshOvBarrier := make(chan struct{})

	reg := NewRegistry()
	reg.RegisterAtomicCredential("mysql", stubAtomicAuthenticator(func(ctx context.Context, target strategy.Target, _ strategy.Credential) registrybridge.Attempt {
		mu.Lock()
		inFlightByKey[target.IP]++
		if inFlightByKey[target.IP] > maxByKey[target.IP] {
			maxByKey[target.IP] = inFlightByKey[target.IP]
		}
		mu.Unlock()

		if mysqlReached.Add(1) == 3 {
			close(mysqlBarrier)
		}
		select {
		case <-mysqlBarrier:
		case <-ctx.Done():
		}

		mu.Lock()
		inFlightByKey[target.IP]--
		mu.Unlock()
		return registrybridge.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
	}))
	reg.RegisterAtomicCredential("ssh", stubAtomicAuthenticator(func(ctx context.Context, target strategy.Target, _ strategy.Credential) registrybridge.Attempt {
		mu.Lock()
		inFlightByKey[target.IP]++
		if inFlightByKey[target.IP] > maxByKey[target.IP] {
			maxByKey[target.IP] = inFlightByKey[target.IP]
		}
		mu.Unlock()

		if target.IP == "10.0.0.3" {
			if sshOvReached.Add(1) == 3 {
				close(sshOvBarrier)
			}
			select {
			case <-sshOvBarrier:
			case <-ctx.Done():
			}
		} else {
			time.Sleep(30 * time.Millisecond)
		}

		mu.Lock()
		inFlightByKey[target.IP]--
		mu.Unlock()
		return registrybridge.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
	}))

	creds := []Credential{
		{Username: "u", Password: "1"},
		{Username: "u", Password: "2"},
		{Username: "u", Password: "3"},
		{Username: "u", Password: "4"},
		{Username: "u", Password: "5"},
		{Username: "u", Password: "6"},
	}

	// 1. MySQL (medium) 默认 K=3，SSH (high) 默认 K=1
	out := RunWithRegistry(context.Background(), reg, []SecurityCandidate{
		{Target: "db", ResolvedIP: "10.0.0.1", Port: 3306, Service: "mysql"},
		{Target: "box", ResolvedIP: "10.0.0.2", Port: 22, Service: "ssh"},
	}, CredentialProbeOptions{
		Concurrency: 6,
		Timeout:     time.Second,
		Credentials: creds,
	})
	if out.Meta.Attempted != 2 || out.Results[0].Status != StatusCompleted || out.Results[1].Status != StatusCompleted {
		t.Fatalf("unexpected run result: %+v", out)
	}
	if maxByKey["10.0.0.1"] != 3 {
		t.Fatalf("expected MySQL(medium) default per-target concurrency 3, got %d", maxByKey["10.0.0.1"])
	}
	if maxByKey["10.0.0.2"] != 1 {
		t.Fatalf("expected SSH(high) default per-target concurrency 1, got %d", maxByKey["10.0.0.2"])
	}

	// 2. 显式 PerTargetConcurrency=3 覆盖 SSH 默认 K=1
	outOverride := RunWithRegistry(context.Background(), reg, []SecurityCandidate{{
		Target: "box2", ResolvedIP: "10.0.0.3", Port: 22, Service: "ssh",
	}}, CredentialProbeOptions{
		Concurrency:          5,
		PerTargetConcurrency: 3,
		Timeout:              time.Second,
		Credentials:          creds,
	})
	if outOverride.Results[0].Status != StatusCompleted || maxByKey["10.0.0.3"] != 3 {
		t.Fatalf("expected explicit PerTargetConcurrency=3 override on SSH, got %+v max=%d", outOverride.Results[0], maxByKey["10.0.0.3"])
	}
}

func TestRunWithRegistryUsesBuiltinCredentialsWhenOverridesMissing(t *testing.T) {
	registry := NewRegistry()
	var seenCreds atomic.Int32
	registry.RegisterAtomicCredential("ssh", stubAtomicAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) registrybridge.Attempt {
		n := seenCreds.Add(1)
		if n == 1 {
			return registrybridge.Attempt{Result: result.Attempt{
				Success:     true,
				Username:    cred.Username,
				Password:    cred.Password,
				Evidence:    "matched",
				FindingType: result.FindingTypeCredentialValid,
			}}
		}
		return registrybridge.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
	}))

	out := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 22, Service: "ssh",
	}}, CredentialProbeOptions{
		Timeout:              time.Second,
		PerTargetConcurrency: 1,
		StopOnSuccess:        true,
	})

	if out.Meta.Attempted != 1 || out.Meta.Succeeded != 1 || seenCreds.Load() == 0 {
		t.Fatalf("expected builtin credentials loaded and attempted, got %+v seen=%d", out, seenCreds.Load())
	}
	if out.Results[0].Username == "" {
		t.Fatalf("expected matched credential username, got %+v", out.Results[0])
	}
}

func TestRunWithRegistryZeroCandidatesKeepsNilResults(t *testing.T) {
	out := RunWithRegistry(context.Background(), NewRegistry(), nil, CredentialProbeOptions{})
	if out.Results != nil {
		t.Fatalf("expected nil results for zero candidates, got %#v", out.Results)
	}
	data, err := out.ToJSON(false)
	if err != nil {
		t.Fatalf("marshal zero-candidate result: %v", err)
	}
	var decoded struct {
		Results []SecurityResult `json:"Results"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal zero-candidate json: %v", err)
	}
	if decoded.Results != nil {
		t.Fatalf("expected JSON null results to decode as nil slice, got %#v", decoded.Results)
	}
	if string(data) != `{"Meta":{"Candidates":0,"Attempted":0,"Succeeded":0,"Failed":0,"Skipped":0},"Results":null}` {
		t.Fatalf("unexpected zero-candidate JSON: %s", string(data))
	}
}

func TestApplyDefaultsFillsCredentialProbeOptions(t *testing.T) {
	opts := CredentialProbeOptions{}
	applyDefaults(&opts)
	if opts.Concurrency != 10 {
		t.Fatalf("expected default concurrency 10, got %d", opts.Concurrency)
	}
	if opts.Timeout != time.Second {
		t.Fatalf("expected default timeout 1s, got %s", opts.Timeout)
	}
}

func TestRunAccountsCanceledCandidates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	candidates := []SecurityCandidate{
		{Target: "a", ResolvedIP: "127.0.0.1", Port: 22, Service: "ssh"},
		{Target: "b", ResolvedIP: "127.0.0.1", Port: 23, Service: "telnet"},
	}
	out := RunWithRegistry(ctx, NewRegistry(), candidates, CredentialProbeOptions{})

	if out.Meta.Candidates != 2 || out.Meta.Failed != 2 || out.Meta.Attempted != 0 || len(out.Results) != 2 {
		t.Fatalf("unexpected canceled run result: %+v", out)
	}
	for i, item := range out.Results {
		if item.Target != candidates[i].Target || item.Status != StatusCanceled || item.ErrorCode != ErrorCodeCanceled {
			t.Fatalf("expected canceled result for %d, got %+v", i, item)
		}
	}
}

func TestRunSkipsUnsupportedCandidates(t *testing.T) {
	out := RunWithRegistry(context.Background(), NewRegistry(), []SecurityCandidate{{Service: "http", Port: 80}}, CredentialProbeOptions{})
	if out.Meta.Candidates != 1 || out.Meta.Skipped != 1 || out.Results[0].Status != StatusSkipped {
		t.Fatalf("expected 1 skipped candidate, got %+v", out)
	}
}

func TestRunUsesDefaultRegistryForRedisUnauthorizedIntegration(t *testing.T) {
	container := testutil.StartRedisNoAuth(t)
	out := Run(context.Background(), []SecurityCandidate{{
		Target: container.Host, ResolvedIP: container.Host, Port: container.Port, Service: "redis",
	}}, CredentialProbeOptions{Timeout: 5 * time.Second, EnableUnauthorized: true})
	if len(out.Results) != 1 || !out.Results[0].Success || out.Results[0].ProbeKind != ProbeKindUnauthorized {
		t.Fatalf("unexpected redis unauthorized integration result: %+v", out)
	}
}

func TestRunUsesDefaultRegistryForMongoDBUnauthorizedIntegration(t *testing.T) {
	container := testutil.StartMongoDBNoAuth(t)
	out := Run(context.Background(), []SecurityCandidate{{
		Target: container.Host, ResolvedIP: container.Host, Port: container.Port, Service: "mongodb",
	}}, CredentialProbeOptions{Timeout: 5 * time.Second, EnableUnauthorized: true})
	if len(out.Results) != 1 || !out.Results[0].Success || out.Results[0].ProbeKind != ProbeKindUnauthorized {
		t.Fatalf("unexpected mongodb unauthorized integration result: %+v", out)
	}
}

func TestRunUsesDefaultRegistryForMongoDBCredentialAfterUnauthorizedMissIntegration(t *testing.T) {
	container := testutil.StartMongoDBWithAuth(t, testutil.MongoDBConfig{Username: "admin", Password: "admin"})
	out := Run(context.Background(), []SecurityCandidate{{
		Target: container.Host, ResolvedIP: container.Host, Port: container.Port, Service: "mongodb",
	}}, CredentialProbeOptions{Timeout: 5 * time.Second, EnableUnauthorized: true})
	if len(out.Results) != 1 || !out.Results[0].Success || out.Results[0].ProbeKind != ProbeKindCredential {
		t.Fatalf("unexpected mongodb fallback integration result: %+v", out)
	}
}

func TestRunUsesDefaultRegistryForMemcachedUnauthorizedIntegration(t *testing.T) {
	container := testutil.StartMemcachedNoAuth(t)
	out := Run(context.Background(), []SecurityCandidate{{
		Target: container.Host, ResolvedIP: container.Host, Port: container.Port, Service: "memcached",
	}}, CredentialProbeOptions{Timeout: 5 * time.Second, EnableUnauthorized: true})
	if len(out.Results) != 1 || !out.Results[0].Success || out.Results[0].ProbeKind != ProbeKindUnauthorized {
		t.Fatalf("unexpected memcached unauthorized integration result: %+v", out)
	}
}

func TestRunUsesDefaultRegistryForZookeeperUnauthorizedIntegration(t *testing.T) {
	container := testutil.StartZookeeperNoAuth(t)
	out := Run(context.Background(), []SecurityCandidate{{
		Target: container.Host, ResolvedIP: container.Host, Port: container.Port, Service: "zookeeper",
	}}, CredentialProbeOptions{Timeout: 5 * time.Second, EnableUnauthorized: true})
	if len(out.Results) != 1 || !out.Results[0].Success || out.Results[0].ProbeKind != ProbeKindUnauthorized {
		t.Fatalf("unexpected zookeeper unauthorized integration result: %+v", out)
	}
}

type stubAtomicAuthenticator func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt

func (f stubAtomicAuthenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	return f(ctx, target, cred)
}

type stubAtomicUnauthorizedChecker func(context.Context, strategy.Target) registrybridge.Attempt

func (f stubAtomicUnauthorizedChecker) CheckUnauthorizedOnce(ctx context.Context, target strategy.Target) registrybridge.Attempt {
	return f(ctx, target)
}
