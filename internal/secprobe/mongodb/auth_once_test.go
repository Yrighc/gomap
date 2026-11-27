package mongodb_test

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	mongodbprobe "github.com/yrighc/gomap/internal/secprobe/mongodb"
	"github.com/yrighc/gomap/internal/secprobe/testutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestMongoDBAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := mongodbprobe.NewAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) (registrybridge.Attempt, error) {
		return registrybridge.Attempt{
			Result: result.Attempt{
				Success:     true,
				Username:    cred.Username,
				Password:    cred.Password,
				Evidence:    "listDatabaseNames succeeded after authentication",
				FindingType: result.FindingTypeCredentialValid,
			},
		}, nil
	})
	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "mongo.local", IP: "127.0.0.1", Port: 27017, Protocol: "mongodb",
	}, strategy.Credential{Username: "alice", Password: "secret"})
	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out.Result)
	}
}

func TestMongoDBUnauthorizedCheckerDistinguishesHitCleanMissAndFailures(t *testing.T) {
	hit := mongodbprobe.NewUnauthorizedChecker(func(context.Context, strategy.Target) error {
		return nil
	}).CheckUnauthorizedOnce(context.Background(), strategy.Target{IP: "127.0.0.1", Port: 27017, Protocol: "mongodb"})
	if !hit.Result.Success || hit.Result.FindingType != result.FindingTypeUnauthorizedAccess {
		t.Fatalf("expected hit, got %+v", hit.Result)
	}

	miss := mongodbprobe.NewUnauthorizedChecker(func(context.Context, strategy.Target) error {
		return errors.New("command listDatabases requires authentication")
	}).CheckUnauthorizedOnce(context.Background(), strategy.Target{IP: "127.0.0.1", Port: 27017, Protocol: "mongodb"})
	if miss.Result.Success || miss.Result.ErrorCode != "" || miss.Result.Error != "" {
		t.Fatalf("expected clean negative miss on requires authentication, got %+v", miss.Result)
	}

	connErr := mongodbprobe.NewUnauthorizedChecker(func(context.Context, strategy.Target) error {
		return errors.New("dial tcp 127.0.0.1:27017: connect: connection refused")
	}).CheckUnauthorizedOnce(context.Background(), strategy.Target{IP: "127.0.0.1", Port: 27017, Protocol: "mongodb"})
	if connErr.Result.ErrorCode != result.ErrorCodeConnection {
		t.Fatalf("expected connection code, got %+v", connErr.Result)
	}
}

func TestMongoDBSilentServerCancelTimeoutAndConcurrency(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				<-hold
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "mongodb"}
	auth := mongodbprobe.NewAuthenticator(nil)
	unauth := mongodbprobe.NewUnauthorizedChecker(nil)

	for _, kind := range []string{"auth", "unauth"} {
		cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
		go func() {
			time.Sleep(40 * time.Millisecond)
			cancelFn()
		}()
		start := time.Now()
		var code result.ErrorCode
		if kind == "auth" {
			code = auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "u", Password: "p"}).Result.ErrorCode
		} else {
			code = unauth.CheckUnauthorizedOnce(cancelCtx, target).Result.ErrorCode
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("%s cancel took too long: %v", kind, elapsed)
		}
		if code != result.ErrorCodeCanceled {
			t.Fatalf("%s expected canceled, got %q", kind, code)
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "u", Password: "p"})
			if got.Result.ErrorCode != result.ErrorCodeTimeout {
				t.Errorf("expected timeout code, got %+v", got.Result)
			}
		}()
	}
	wg.Wait()
}

func TestMongoDBIntegration(t *testing.T) {
	noAuth := testutil.StartMongoDBNoAuth(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hit := mongodbprobe.NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(ctx, strategy.Target{
		Host: noAuth.Host, IP: noAuth.Host, Port: noAuth.Port, Protocol: "mongodb",
	})
	if !hit.Result.Success {
		t.Fatalf("expected mongodb unauthorized success, got %+v", hit.Result)
	}
}
