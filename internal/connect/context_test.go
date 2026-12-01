package connect

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yrighc/gomap/config/common"
)

// 明确观测 Read 入口，避免靠 Sleep 猜测取消发生时的位置。
type observedReadConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
	reading atomic.Bool
}

func (conn *observedReadConn) Read(buf []byte) (int, error) {
	conn.reading.Store(true)
	defer conn.reading.Store(false)
	conn.once.Do(func() { close(conn.started) })
	return conn.Conn.Read(buf)
}

func pipeFixture(t *testing.T) (*observedReadConn, net.Conn) {
	t.Helper()
	client, peer := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = peer.Close()
	})
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	return &observedReadConn{Conn: client, started: make(chan struct{})}, peer
}

func waitReadStarted(t *testing.T, conn *observedReadConn) {
	t.Helper()
	select {
	case <-conn.started:
	case <-time.After(time.Second):
		t.Fatal("read did not start")
	}
}

func waitReadResult(t *testing.T, done <-chan string) string {
	t.Helper()
	select {
	case value := <-done:
		return value
	case <-time.After(time.Second):
		t.Fatal("read did not return promptly")
		return ""
	}
}

func asyncRead(t *testing.T, ctx context.Context, conn net.Conn) <-chan string {
	t.Helper()
	result := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		result <- ReadWithTimeoutContext(ctx, conn, make([]byte, 32), 5*time.Second)
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("reader goroutine did not exit")
		}
	})
	return result
}

func TestReadCancellationIsIsolatedAndSynchronous(t *testing.T) {
	first, firstPeer := pipeFixture(t)
	second, secondPeer := pipeFixture(t)
	firstCtx, firstCancel := context.WithCancel(context.Background())
	secondCtx, secondCancel := context.WithCancel(context.Background())
	t.Cleanup(firstCancel)
	t.Cleanup(secondCancel)
	firstDone := asyncRead(t, firstCtx, first)
	secondDone := asyncRead(t, secondCtx, second)
	waitReadStarted(t, first)
	waitReadStarted(t, second)

	firstCancel()
	if result := waitReadResult(t, firstDone); result != "" {
		t.Fatalf("canceled read returned %q", result)
	}
	if first.reading.Load() {
		t.Fatal("Read still running after return")
	}
	if _, err := firstPeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("canceled connection not closed: %v", err)
	}
	select {
	case result := <-secondDone:
		t.Fatalf("unrelated context read ended: %q", result)
	default:
	}
	if _, err := secondPeer.Write([]byte{0xe9}); err != nil {
		t.Fatal(err)
	}
	if result := waitReadResult(t, secondDone); result != "é" {
		t.Fatalf("ISO8859-1 decoding changed: %q", result)
	}

	// 正常返回后解除取消绑定，不提前关闭调用者持有的连接。
	secondCancel()
	reused := asyncRead(t, context.Background(), second)
	if _, err := secondPeer.Write([]byte("reused")); err != nil {
		t.Fatalf("normal return closed caller connection: %v", err)
	}
	if result := waitReadResult(t, reused); result != "reused" {
		t.Fatalf("connection not reusable: %q", result)
	}
}

func TestReadTimeoutReturnsWithoutDetachedReader(t *testing.T) {
	conn, peer := pipeFixture(t)
	if result := ReadWithTimeoutContext(context.Background(), conn, make([]byte, 8), 20*time.Millisecond); result != "" {
		t.Fatalf("timeout returned %q", result)
	}
	if conn.reading.Load() {
		t.Fatal("timed-out Read still running")
	}
	result := asyncRead(t, context.Background(), conn)
	if _, err := peer.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if value := waitReadResult(t, result); value != "ok" {
		t.Fatalf("timeout unexpectedly closed caller connection: %q", value)
	}
}

func TestFTPAuthTLSReadCancellation(t *testing.T) {
	conn, peer := pipeFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan struct{})
	var ok bool
	var response string
	go func() {
		defer close(done)
		ok, response = CheckStartTLSUpgradeContext(ctx, conn, "ftp")
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("FTP goroutine did not exit")
		}
	})
	command := make([]byte, len("AUTH TLS\r\n"))
	if _, err := io.ReadFull(peer, command); err != nil {
		t.Fatal(err)
	}
	if string(command) != "AUTH TLS\r\n" {
		t.Fatalf("probe command changed: %q", command)
	}
	waitReadStarted(t, conn)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("FTP read did not exit on cancellation")
	}
	if ok || response != "" {
		t.Fatalf("canceled FTP probe succeeded: %v %q", ok, response)
	}
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("FTP canceled connection not closed: %v", err)
	}
}

func TestMatchRulesCanceledBeforeRegex(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// nil Regex 是哨兵：取消后不得开始匹配，也不修改共享 Regex 字段。
	_, _, _, ok := MatchRulesContext(ctx, "anything", []common.MatchRule{{}}, false, false, "127.0.0.1", 0)
	if ok {
		t.Fatal("canceled match succeeded")
	}
}
