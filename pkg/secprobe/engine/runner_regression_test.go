package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestExpiredOperationBeforeProviderIsInterrupted(t *testing.T) {
	for _, capability := range []strategy.Capability{strategy.CapabilityCredential, strategy.CapabilityUnauthorized} {
		t.Run(string(capability), func(t *testing.T) {
			plan := credPlan("127.0.0.1", 22, "ssh", 1, true, time.Nanosecond)
			plan.Capabilities = []strategy.Capability{capability}
			if capability == strategy.CapabilityUnauthorized {
				plan.Capabilities = append(plan.Capabilities, strategy.CapabilityCredential)
			}
			called, loaded := false, false
			out := Run(context.Background(), RunOptions{GlobalConcurrency: 1}, []Job{{
				Plan:             plan,
				CredentialLoader: func() ([]strategy.Credential, error) { loaded = true; return makeCreds(2), nil },
				Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
					called = true
					return registrybridge.Attempt{}
				}),
				UnauthorizedChecker: stubUnauthorizedChecker(func(context.Context, strategy.Target) registrybridge.Attempt {
					called = true
					return registrybridge.Attempt{}
				}),
			}})
			if called || out[0].Attempted || out[0].Attempts != 0 || out[0].Status != result.StatusInterrupted || out[0].ErrorCode != result.ErrorCodeTimeout {
				t.Fatalf("expired operation called=%v out=%+v", called, out[0])
			}
			if capability == strategy.CapabilityUnauthorized && loaded {
				t.Fatal("expired unauthorized check must not load credentials")
			}
		})
	}
}

func TestCancellationDuringCredentialLoadingWins(t *testing.T) {
	for _, tc := range []struct {
		name  string
		creds []strategy.Credential
		err   error
	}{
		{name: "empty"}, {name: "failure", err: errors.New("dictionary failed")}, {name: "loaded", creds: makeCreds(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			out := Run(ctx, RunOptions{GlobalConcurrency: 1}, []Job{{
				Plan:             credPlan("127.0.0.1", 22, "ssh", 1, true, time.Second),
				CredentialLoader: func() ([]strategy.Credential, error) { cancel(); return tc.creds, tc.err },
				Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
					t.Error("provider called after cancel")
					return registrybridge.Attempt{}
				}),
			}})
			if out[0].Status != result.StatusCanceled || out[0].ErrorCode != result.ErrorCodeCanceled || out[0].Attempted || out[0].CredentialError != nil {
				t.Fatalf("cancel lost: %+v", out[0])
			}
		})
	}
}

func TestUnsupportedScopeRejectedWithoutLoadingOrCalling(t *testing.T) {
	for _, scope := range []string{"per_host", "unknown", ""} {
		t.Run(string(scope), func(t *testing.T) {
			plan := credPlan("127.0.0.1", 22, "ssh", 1, true, time.Second)
			plan.Execution.ConcurrencyScope = scope
			valid := credPlan("127.0.0.2", 22, "ssh", 1, true, time.Second)
			calls := 0
			auth := stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) registrybridge.Attempt {
				calls++
				return registrybridge.Attempt{Result: result.Attempt{Success: true}}
			})
			out := Run(context.Background(), RunOptions{GlobalConcurrency: 1}, []Job{
				{Plan: plan, CredentialLoader: func() ([]strategy.Credential, error) {
					t.Error("invalid plan loaded dictionary")
					return makeCreds(1), nil
				}, Authenticator: auth},
				{Plan: valid, Credentials: makeCreds(1), Authenticator: auth},
			})
			if calls != 1 || out[0].Status != result.StatusInterrupted || out[0].ErrorCode != result.ErrorCodeConfiguration || out[0].Attempted || out[1].Status != result.StatusMatched {
				t.Fatalf("scope=%q calls=%d out=%+v", scope, calls, out)
			}
		})
	}
}
