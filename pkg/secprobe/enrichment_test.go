package secprobe

import (
	"context"
	"reflect"
	"testing"

	"github.com/yrighc/gomap/internal/secprobe/core"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestEnrichResultRoutesToSpecificEnricher(t *testing.T) {
	services := []string{"redis", "mongodb", "postgresql", "mysql", "elasticsearch"}
	for _, svc := range services {
		t.Run(svc, func(t *testing.T) {
			called := map[string]int{}
			restore := stubEnrichmentRouters(
				func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
					called["redis"]++
					r.Enrichment = map[string]any{"source": "redis"}
					return r
				},
				func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
					called["mongodb"]++
					r.Enrichment = map[string]any{"source": "mongodb"}
					return r
				},
				func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
					called["postgresql"]++
					r.Enrichment = map[string]any{"source": "postgresql"}
					return r
				},
				func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
					called["mysql"]++
					r.Enrichment = map[string]any{"source": "mysql"}
					return r
				},
				func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
					called["elasticsearch"]++
					r.Enrichment = map[string]any{"source": "elasticsearch"}
					return r
				},
			)
			defer restore()

			got := enrichResult(context.Background(), core.SecurityResult{Service: svc}, CredentialProbeOptions{})
			if called[svc] != 1 {
				t.Fatalf("expected %s enricher called once, got %v", svc, called)
			}
			for _, other := range services {
				if other != svc && called[other] != 0 {
					t.Fatalf("expected %s enricher idle, got %v", other, called)
				}
			}
			if !reflect.DeepEqual(got.Enrichment, map[string]any{"source": svc}) {
				t.Fatalf("unexpected enrichment: %+v", got)
			}
		})
	}
}

func TestRunWithRegistryAddsEnrichmentWhenEnabledAndPreservesStatus(t *testing.T) {
	registry := NewRegistry()
	registry.RegisterAtomicCredential("postgresql", stubAtomicAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Success:     true,
			Username:    "postgres",
			Password:    "postgres",
			Evidence:    "PostgreSQL authentication succeeded",
			FindingType: result.FindingTypeCredentialValid,
		}}
	}))

	restore := stubEnrichmentRunner(func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
		// 即使内部尝试篡改 Status/Success，applyEnrichment 也只应用 Enrichment 负载，不覆盖执行状态。
		r.Status = StatusInterrupted
		r.ErrorCode = ErrorCodeConnection
		r.Enrichment = map[string]any{"payload": "SELECT version();\n\nPostgreSQL 16.2"}
		return r
	})
	defer restore()

	got := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target:     "demo",
		ResolvedIP: "127.0.0.1",
		Port:       5432,
		Service:    "postgresql",
	}}, CredentialProbeOptions{
		EnableEnrichment: true,
		StopOnSuccess:    true,
		Credentials:      []Credential{{Username: "postgres", Password: "postgres"}},
	})

	item := got.Results[0]
	if item.Status != StatusMatched || item.ErrorCode != "" || !item.Success {
		t.Fatalf("enrichment must not overwrite execution status, got %+v", item)
	}
	if !reflect.DeepEqual(item.Enrichment, map[string]any{"payload": "SELECT version();\n\nPostgreSQL 16.2"}) {
		t.Fatalf("expected postgresql enrichment payload, got %+v", item)
	}
}

func TestRunWithRegistrySkipsEnrichmentWhenDisabledFailedOrCanceled(t *testing.T) {
	registry := NewRegistry()
	registry.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Success:     true,
			Evidence:    "INFO returned redis_version",
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}))

	calls := 0
	restore := stubEnrichmentRunner(func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
		calls++
		r.Enrichment = map[string]any{"info_excerpt": "should not run"}
		return r
	})
	defer restore()

	// 1. EnableEnrichment=false 时跳过
	disabled := RunWithRegistry(context.Background(), registry, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{EnableUnauthorized: true})
	if calls != 0 || disabled.Results[0].Enrichment != nil {
		t.Fatalf("expected no enrichment when disabled, calls=%d got=%+v", calls, disabled.Results[0])
	}

	// 2. 探测失败时不补采
	failReg := NewRegistry()
	failReg.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:     "dial failed",
			ErrorCode: result.ErrorCodeConnection,
		}}
	}))
	failed := RunWithRegistry(context.Background(), failReg, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{EnableUnauthorized: true, EnableEnrichment: true})
	if calls != 0 || failed.Results[0].Enrichment != nil {
		t.Fatalf("expected no enrichment on failed probe, calls=%d got=%+v", calls, failed.Results[0])
	}

	// 3. 父 context 取消后不启动新补采
	ctx, cancel := context.WithCancel(context.Background())
	cancelReg := NewRegistry()
	cancelReg.RegisterAtomicUnauthorized("redis", stubAtomicUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
		cancel()
		return registrybridge.Attempt{Result: result.Attempt{
			Success:     true,
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}))
	canceled := RunWithRegistry(ctx, cancelReg, []SecurityCandidate{{
		Target: "demo", ResolvedIP: "127.0.0.1", Port: 6379, Service: "redis",
	}}, CredentialProbeOptions{EnableUnauthorized: true, EnableEnrichment: true})
	if calls != 0 || canceled.Results[0].Enrichment != nil || canceled.Results[0].Status != StatusCanceled {
		t.Fatalf("expected no enrichment after cancel, calls=%d got=%+v", calls, canceled.Results[0])
	}
}

func TestApplyEnrichmentReturnsCopyAndKeepsFindingSemantics(t *testing.T) {
	original := []core.SecurityResult{{
		Service:     "redis",
		ProbeKind:   ProbeKindUnauthorized,
		FindingType: FindingTypeUnauthorizedAccess,
		Status:      StatusMatched,
		Success:     true,
	}}

	restore := stubEnrichmentRunner(func(_ context.Context, r core.SecurityResult, _ CredentialProbeOptions) core.SecurityResult {
		r.Enrichment = map[string]any{"error": "enrichment failed"}
		return r
	})
	defer restore()

	got := applyEnrichment(context.Background(), original, CredentialProbeOptions{EnableEnrichment: true})
	if original[0].Enrichment != nil {
		t.Fatalf("expected original slice untouched, got %+v", original[0])
	}
	if !got[0].Success || got[0].Status != StatusMatched || !reflect.DeepEqual(got[0].Enrichment, map[string]any{"error": "enrichment failed"}) {
		t.Fatalf("unexpected enriched copy: %+v", got[0])
	}
}

func stubEnrichmentRunner(fn func(context.Context, core.SecurityResult, CredentialProbeOptions) core.SecurityResult) func() {
	old := runEnrichment
	runEnrichment = fn
	return func() { runEnrichment = old }
}

func stubEnrichmentRouters(
	redisFn func(context.Context, core.SecurityResult, CredentialProbeOptions) core.SecurityResult,
	mongodbFn func(context.Context, core.SecurityResult, CredentialProbeOptions) core.SecurityResult,
	postgresqlFn func(context.Context, core.SecurityResult, CredentialProbeOptions) core.SecurityResult,
	mysqlFn func(context.Context, core.SecurityResult, CredentialProbeOptions) core.SecurityResult,
	elasticsearchFn func(context.Context, core.SecurityResult, CredentialProbeOptions) core.SecurityResult,
) func() {
	oldRedis := enrichRedisResult
	oldMongoDB := enrichMongoDBResult
	oldPostgreSQL := enrichPostgreSQLResult
	oldMySQL := enrichMySQLResult
	oldElasticsearch := enrichElasticsearchResult
	enrichRedisResult = redisFn
	enrichMongoDBResult = mongodbFn
	enrichPostgreSQLResult = postgresqlFn
	enrichMySQLResult = mysqlFn
	enrichElasticsearchResult = elasticsearchFn
	return func() {
		enrichRedisResult = oldRedis
		enrichMongoDBResult = oldMongoDB
		enrichPostgreSQLResult = oldPostgreSQL
		enrichMySQLResult = oldMySQL
		enrichElasticsearchResult = oldElasticsearch
	}
}
