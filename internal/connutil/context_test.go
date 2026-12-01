package connutil

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

func TestCloseOnCancelWaitsForCloseCompletion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local, peer := net.Pipe()
	defer peer.Close()
	defer local.Close()
	conn := &gatedCloseConn{Conn: local, started: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(conn.release) }) }
	defer release()
	unbind := CloseOnCancel(ctx, conn)
	cancel()
	select {
	case <-conn.started:
	case <-time.After(time.Second):
		t.Fatal("cancel did not close connection")
	}
	done := make(chan struct{})
	go func() { unbind(); close(done) }()
	select {
	case <-done:
		t.Fatal("unbind returned while close callback was still running")
	case <-time.After(20 * time.Millisecond):
	}
	release()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unbind failed to join close callback")
	}
}

func TestCloseOnCancelUnbindLeavesConnectionToOwner(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	unbind := CloseOnCancel(ctx, local)
	unbind()
	cancel()
	_ = local.SetDeadline(time.Now().Add(time.Second))
	_ = peer.SetDeadline(time.Now().Add(time.Second))
	written := make(chan error, 1)
	go func() { _, err := peer.Write([]byte("x")); written <- err }()
	buf := make([]byte, 1)
	if _, err := local.Read(buf); err != nil {
		t.Fatalf("unbound connection unexpectedly closed: %v", err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

type gatedCloseConn struct {
	net.Conn
	started, release chan struct{}
}

func (c *gatedCloseConn) Close() error {
	close(c.started)
	<-c.release
	return c.Conn.Close()
}
