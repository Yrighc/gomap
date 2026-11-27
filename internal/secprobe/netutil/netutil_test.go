package netutil

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestBindConnClampsDeadlineAndClosesOnceOnCancel(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	cc := BindConn(ctx, client)
	// 尝试清除或延长 deadline 不应突破 ctx 截止时间
	if err := cc.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("SetDeadline(zero) failed: %v", err)
	}
	if err := cc.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline(future) failed: %v", err)
	}

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := cc.Read(buf)
		readDone <- err
	}()

	cancel()
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("expected blocked read to fail after cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read did not unblock on context cancel")
	}

	if err := cc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("unexpected close error: %v", err)
	}
}

func TestDialTCPCanceledBeforeDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := DialTCP(ctx, "127.0.0.1:1")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestContextConnDoubleCloseIsIdempotentBeforeAndAfterCancel(t *testing.T) {
	s1, c1 := net.Pipe()
	defer func() { _ = s1.Close() }()
	ctx1, cancel1 := context.WithTimeout(context.Background(), time.Second)
	defer cancel1()
	cc1 := BindConn(ctx1, c1)
	_ = cc1.Close()
	_ = cc1.Close()

	s2, c2 := net.Pipe()
	defer func() { _ = s2.Close() }()
	ctx2, cancel2 := context.WithCancel(context.Background())
	cc2 := BindConn(ctx2, c2)
	cancel2()
	_ = cc2.Close()
	_ = cc2.Close()
}
