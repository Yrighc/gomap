package mongodb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/engine"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/x/mongo/driver"
)

func TestSASLFailuresPreserveUnderlyingCause(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want result.ErrorCode
	}{
		{"timeout", context.DeadlineExceeded, result.ErrorCodeTimeout},
		{"canceled", context.Canceled, result.ErrorCodeCanceled},
		{"eof", io.EOF, result.ErrorCodeConnection},
		{"network", errors.New("connection reset by peer"), result.ErrorCodeConnection},
		{"unknown", errors.New("invalid server challenge"), result.ErrorCodeInsufficientConfirmation},
		{"driver rejection", driver.Error{Code: 18, Message: "rejected"}, result.ErrorCodeAuthentication},
		{"command rejection", mongo.CommandError{Code: 18, Message: "rejected"}, result.ErrorCodeAuthentication},
		{"requires authentication", mongo.CommandError{Code: 13, Message: "requires authentication"}, result.ErrorCodeAuthentication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fmt.Errorf("sasl conversation error: unable to authenticate using mechanism SCRAM-SHA-256: %w", tc.err)
			if got := classifyMongoFailure(err); got != tc.want {
				t.Fatalf("got %s want %s for %v", got, tc.want, err)
			}
		})
	}
}

func TestSASLTimeoutStopsCredentialLoopAndUnauthorizedFallback(t *testing.T) {
	oldAuth, oldUnauth := openMongoCredentialClient, openMongoUnauthorizedClient
	t.Cleanup(func() { openMongoCredentialClient = oldAuth; openMongoUnauthorizedClient = oldUnauth })
	for _, kind := range []strategy.Capability{strategy.CapabilityCredential, strategy.CapabilityUnauthorized} {
		t.Run(string(kind), func(t *testing.T) {
			calls, closed, loaded := 0, 0, 0
			client := fakeMongoClient{
				listDatabaseNames: func(context.Context, any) ([]string, error) {
					calls++
					return nil, fmt.Errorf("sasl conversation error: %w", context.DeadlineExceeded)
				},
				disconnect: func(context.Context) error { closed++; return nil },
			}
			openMongoCredentialClient = func(context.Context, strategy.Target, time.Duration, strategy.Credential) (mongoClient, error) {
				return client, nil
			}
			openMongoUnauthorizedClient = func(context.Context, strategy.Target, time.Duration) (mongoClient, error) { return client, nil }
			caps := []strategy.Capability{strategy.CapabilityCredential}
			if kind == strategy.CapabilityUnauthorized {
				caps = append([]strategy.Capability{kind}, caps...)
			}
			out := engine.Run(context.Background(), engine.RunOptions{GlobalConcurrency: 1}, []engine.Job{{
				Plan: strategy.Plan{Target: strategy.Target{IP: "127.0.0.1", Port: 27017, Protocol: "mongodb"}, Capabilities: caps, Execution: strategy.ExecutionPolicy{ConcurrencyScope: "per_target", ConcurrencyValue: 1, Timeout: time.Second}},
				CredentialLoader: func() ([]strategy.Credential, error) {
					loaded++
					return []strategy.Credential{{Password: "one"}, {Password: "two"}}, nil
				},
				Authenticator: NewAuthenticator(nil), UnauthorizedChecker: NewUnauthorizedChecker(nil),
			}})
			if calls != 1 || closed != 1 || out[0].Status != result.StatusInterrupted || out[0].ErrorCode != result.ErrorCodeTimeout {
				t.Fatalf("calls=%d closed=%d output=%+v", calls, closed, out)
			}
			if kind == strategy.CapabilityUnauthorized && loaded != 0 {
				t.Fatal("failed unauthorized check must not load credentials")
			}
		})
	}
}
