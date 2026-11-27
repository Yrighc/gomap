package amqp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeAMQPClient struct {
	channelErr   error
	channelCalls int
	closeCalls   int
}

func (c *fakeAMQPClient) Channel() (amqpChannel, error) {
	c.channelCalls++
	if c.channelErr != nil {
		return nil, c.channelErr
	}
	return &fakeAMQPChannel{}, nil
}

func (c *fakeAMQPClient) Close() error {
	c.closeCalls++
	return nil
}

type fakeAMQPChannel struct {
	closeCalls int
	closeErr   error
}

func (c *fakeAMQPChannel) Close() error {
	c.closeCalls++
	return c.closeErr
}

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "mq.internal", IP: "127.0.0.1", Port: 5672, Protocol: "amqp",
	}, strategy.Credential{Username: "guest", Password: "guest"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsFailures(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return errors.New(`Exception (403) Reason: "ACCESS_REFUSED - Login was refused using authentication mechanism PLAIN"`)
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host: "mq.internal", IP: "127.0.0.1", Port: 5672, Protocol: "amqp",
	}, strategy.Credential{Username: "guest", Password: "wrong"})

	if out.Result.ErrorCode != result.ErrorCodeAuthentication {
		t.Fatalf("expected authentication code, got %+v", out)
	}
}

func TestAuthenticatorRequiresChannelConfirmation(t *testing.T) {
	originalDial := dialAMQP
	t.Cleanup(func() { dialAMQP = originalDial })

	client := &fakeAMQPClient{channelErr: errors.New(`Exception (504) Reason: "CHANNEL_ERROR - expected 'channel.open'"`)}
	dialAMQP = func(context.Context, string) (amqpClient, error) {
		return client, nil
	}

	out := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "mq.internal", IP: "127.0.0.1", Port: 5672, Protocol: "amqp",
	}, strategy.Credential{Username: "guest", Password: "guest"})

	if out.Result.Success || out.Result.ErrorCode != result.ErrorCodeConnection {
		t.Fatalf("expected connection error on channel open failure, got %+v", out.Result)
	}
	if client.closeCalls != 1 {
		t.Fatalf("expected client closed once, got %d", client.closeCalls)
	}
}

func TestBuildAMQPURLUsesAMQPSForPort5671(t *testing.T) {
	got := buildAMQPURL(strategy.Target{IP: "10.0.0.8", Port: 5671, Protocol: "amqp"}, strategy.Credential{Username: "guest", Password: "s3cret"})
	if got != "amqps://guest:s3cret@10.0.0.8:5671/" {
		t.Fatalf("expected amqps url, got %q", got)
	}
}

func TestAMQPAuthenticatorSilentHandshakeCancelAndTimeout(t *testing.T) {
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
	auth := NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "amqp"}

	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, target, strategy.Credential{Username: "guest", Password: "guest"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}

	toCtx, toCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer toCancel()
	toOut := auth.AuthenticateOnce(toCtx, target, strategy.Credential{Username: "guest", Password: "guest"})
	if toOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout code, got %+v", toOut.Result)
	}
}
