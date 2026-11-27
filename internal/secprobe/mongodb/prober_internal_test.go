package mongodb

import (
	"context"
	"errors"
	"testing"
	"time"

	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeMongoClient struct {
	listDatabaseNames func(context.Context, any) ([]string, error)
	disconnect        func(context.Context) error
}

func (f fakeMongoClient) ListDatabaseNames(ctx context.Context, filter any) ([]string, error) {
	if f.listDatabaseNames != nil {
		return f.listDatabaseNames(ctx, filter)
	}
	return nil, nil
}

func (f fakeMongoClient) Disconnect(ctx context.Context) error {
	if f.disconnect != nil {
		return f.disconnect(ctx)
	}
	return nil
}

func TestMongoURIsAndRealPathDisconnect(t *testing.T) {
	if got := mongoURI("2001:db8::1", 27017); got != "mongodb://[2001:db8::1]:27017/?directConnection=true" {
		t.Fatalf("mongoURI = %q", got)
	}
	if got := mongoCredentialURI(strategy.Target{IP: "2001:db8::1", Port: 27017}, strategy.Credential{Username: "user@example.com", Password: "p@ss:word"}); got != "mongodb://user%40example.com:p%40ss%3Aword@[2001:db8::1]:27017/?directConnection=true" {
		t.Fatalf("mongoCredentialURI = %q", got)
	}

	originalOpen := openMongoCredentialClient
	t.Cleanup(func() { openMongoCredentialClient = originalOpen })

	disconnectCalled := false
	openMongoCredentialClient = func(_ context.Context, target strategy.Target, timeout time.Duration, cred strategy.Credential) (mongoClient, error) {
		return fakeMongoClient{
			listDatabaseNames: func(context.Context, any) ([]string, error) {
				return []string{"admin"}, nil
			},
			disconnect: func(context.Context) error {
				disconnectCalled = true
				return nil
			},
		}, nil
	}

	out := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "mongo.local", IP: "127.0.0.1", Port: 27017, Protocol: "mongodb",
	}, strategy.Credential{Username: "alice", Password: "secret"})
	if !out.Result.Success || !disconnectCalled {
		t.Fatalf("expected success and disconnect, out=%+v disconnect=%v", out.Result, disconnectCalled)
	}

	// 空库列表应返回 insufficient_confirmation
	openMongoCredentialClient = func(context.Context, strategy.Target, time.Duration, strategy.Credential) (mongoClient, error) {
		return fakeMongoClient{
			listDatabaseNames: func(context.Context, any) ([]string, error) { return []string{}, nil },
		}, nil
	}
	emptyOut := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "mongo.local", IP: "127.0.0.1", Port: 27017, Protocol: "mongodb",
	}, strategy.Credential{Username: "alice", Password: "secret"})
	if emptyOut.Result.ErrorCode != result.ErrorCodeInsufficientConfirmation {
		t.Fatalf("expected insufficient_confirmation, got %+v", emptyOut.Result)
	}

	// 错误分支清理
	_ = errors.New("ok")
	var _ registrybridge.CredentialAuthenticator = NewAuthenticator(nil)
	var _ registrybridge.UnauthorizedChecker = NewUnauthorizedChecker(nil)
}
