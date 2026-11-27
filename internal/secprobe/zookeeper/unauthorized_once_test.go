package zookeeper

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/go-zookeeper/zk"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeZKClient struct {
	children     []string
	childrenErr  error
	childrenPath string
	blockCh      chan struct{}
	closed       bool
	mu           sync.Mutex
}

func (f *fakeZKClient) Children(path string) ([]string, error) {
	f.childrenPath = path
	if f.blockCh != nil {
		<-f.blockCh
	}
	if f.childrenErr != nil {
		return nil, f.childrenErr
	}
	return append([]string(nil), f.children...), nil
}

func (f *fakeZKClient) Close() {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		if f.blockCh != nil {
			close(f.blockCh)
		}
	}
	f.mu.Unlock()
}

type fakeNetError struct {
	message string
	timeout bool
}

func (e fakeNetError) Error() string   { return e.message }
func (e fakeNetError) Timeout() bool   { return e.timeout }
func (e fakeNetError) Temporary() bool { return false }

func TestZookeeperUnauthorizedCheckerFindsReadableRoot(t *testing.T) {
	original := openZookeeper
	t.Cleanup(func() { openZookeeper = original })

	client := &fakeZKClient{children: []string{"zookeeper", "app"}}
	openZookeeper = func(context.Context, strategy.Target, time.Duration) (zkSession, error) {
		return client, nil
	}

	out := NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 2181, Protocol: "zookeeper",
	})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeUnauthorizedAccess {
		t.Fatalf("expected zookeeper unauthorized success, got %+v", out.Result)
	}
	if client.childrenPath != "/" || !client.closed {
		t.Fatalf("unexpected client path=%q closed=%v", client.childrenPath, client.closed)
	}
}

func TestZookeeperUnauthorizedCheckerDistinguishesNoAuthFromFailures(t *testing.T) {
	original := openZookeeper
	t.Cleanup(func() { openZookeeper = original })

	openZookeeper = func(context.Context, strategy.Target, time.Duration) (zkSession, error) {
		return &fakeZKClient{childrenErr: zk.ErrNoAuth}, nil
	}
	miss := NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 2181, Protocol: "zookeeper",
	})
	if miss.Result.Success || miss.Result.ErrorCode != "" || miss.Result.Error != "" {
		t.Fatalf("expected clean negative miss on zk.ErrNoAuth, got %+v", miss.Result)
	}

	openZookeeper = func(context.Context, strategy.Target, time.Duration) (zkSession, error) {
		return nil, errors.New("dial tcp 127.0.0.1:2181: connection refused")
	}
	connErr := NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(context.Background(), strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 2181, Protocol: "zookeeper",
	})
	if connErr.Result.ErrorCode != result.ErrorCodeConnection {
		t.Fatalf("expected connection error, got %+v", connErr.Result)
	}
}

func TestZookeeperUnauthorizedCheckerCancelsBlockedChildrenPromptly(t *testing.T) {
	original := openZookeeper
	t.Cleanup(func() { openZookeeper = original })

	client := &fakeZKClient{
		blockCh:     make(chan struct{}),
		childrenErr: zk.ErrConnectionClosed,
	}
	openZookeeper = func(context.Context, strategy.Target, time.Duration) (zkSession, error) {
		return client, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	out := NewUnauthorizedChecker(nil).CheckUnauthorizedOnce(ctx, strategy.Target{
		Host: "demo", IP: "127.0.0.1", Port: 2181, Protocol: "zookeeper",
	})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("blocked Children did not abort promptly on cancel: %v", elapsed)
	}
	if out.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", out.Result)
	}
	if !client.closed {
		t.Fatal("expected client closed on cancel")
	}
}

func TestZookeeperRealWireProtocolConcurrencyCancelTimeoutAndNoLeak(t *testing.T) {
	// 1. 真实 ZooKeeper wire 协议服务端：验证正常未授权、ErrNoAuth 洁净未命中、并发及无泄漏
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var rejectNoAuth atomicBool
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go serveFakeZK(c, rejectNoAuth.get())
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	checker := NewUnauthorizedChecker(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "zookeeper"}

	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			out := checker.CheckUnauthorizedOnce(ctx, target)
			if !out.Result.Success || out.Result.FindingType != result.FindingTypeUnauthorizedAccess {
				errs <- "expected unauthorized success, got " + out.Result.Error
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}

	rejectNoAuth.set(true)
	missCtx, missCancel := context.WithTimeout(context.Background(), time.Second)
	defer missCancel()
	missOut := checker.CheckUnauthorizedOnce(missCtx, target)
	if missOut.Result.Success || missOut.Result.ErrorCode != "" || missOut.Result.Error != "" {
		t.Fatalf("expected clean miss on ErrNoAuth, got %+v", missOut.Result)
	}

	// 2. 静默端口测试：主动取消应在 <200ms 返回，亚秒超时不被拉长，无 goroutine 泄漏
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("silent listen: %v", err)
	}
	defer func() { _ = silentLn.Close() }()
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			c, aErr := silentLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				<-hold
			}(c)
		}
	}()
	sHost, sPortStr, _ := net.SplitHostPort(silentLn.Addr().String())
	sPort, _ := strconv.Atoi(sPortStr)
	silentTarget := strategy.Target{Host: sHost, IP: sHost, Port: sPort, Protocol: "zookeeper"}

	baseGoroutines := runtime.NumGoroutine()

	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancelFn()
	}()
	start := time.Now()
	canceledOut := checker.CheckUnauthorizedOnce(cancelCtx, silentTarget)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("zk active cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}

	toCtx, toCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer toCancel()
	start = time.Now()
	toOut := checker.CheckUnauthorizedOnce(toCtx, silentTarget)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("zk timeout took too long: %v", elapsed)
	}
	if toOut.Result.ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout code, got %+v", toOut.Result)
	}

	time.Sleep(30 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, after)
	}
}

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (a *atomicBool) set(v bool) { a.mu.Lock(); a.v = v; a.mu.Unlock() }
func (a *atomicBool) get() bool  { a.mu.Lock(); defer a.mu.Unlock(); return a.v }

func serveFakeZK(conn net.Conn, denyAuth bool) {
	defer func() { _ = conn.Close() }()
	// 读取 ConnectRequest
	if _, err := readZKFrame(conn); err != nil {
		return
	}
	// 返回 ConnectResponse (sessionID=1)
	resp := make([]byte, 4+36)
	binary.BigEndian.PutUint32(resp[0:4], 36)
	binary.BigEndian.PutUint32(resp[4:8], 0)
	binary.BigEndian.PutUint32(resp[8:12], 5000)
	binary.BigEndian.PutUint64(resp[12:20], 1)
	binary.BigEndian.PutUint32(resp[20:24], 16)
	if _, err := conn.Write(resp); err != nil {
		return
	}
	// 读取 GetChildren2 请求
	req, err := readZKFrame(conn)
	if err != nil || len(req) < 8 {
		return
	}
	xid := binary.BigEndian.Uint32(req[0:4])
	if denyAuth {
		out := make([]byte, 20)
		errNoAuth := zkErrNoAuth
		binary.BigEndian.PutUint32(out[0:4], 16)
		binary.BigEndian.PutUint32(out[4:8], xid)
		binary.BigEndian.PutUint64(out[8:16], 1)
		binary.BigEndian.PutUint32(out[16:20], uint32(errNoAuth))
		_, _ = conn.Write(out)
		return
	}
	// 成功返回 1 个子节点 "zookeeper"
	child := "zookeeper"
	payloadLen := 16 + 4 + 4 + len(child)
	out := make([]byte, 4+payloadLen)
	binary.BigEndian.PutUint32(out[0:4], uint32(payloadLen))
	binary.BigEndian.PutUint32(out[4:8], xid)
	binary.BigEndian.PutUint64(out[8:16], 1)
	binary.BigEndian.PutUint32(out[16:20], 0)
	binary.BigEndian.PutUint32(out[20:24], 1)
	binary.BigEndian.PutUint32(out[24:28], uint32(len(child)))
	copy(out[28:], child)
	_, _ = conn.Write(out)
	_, _ = io.ReadAll(conn)
}

func TestZookeeperClassifyNetTimeoutAndUnknownError(t *testing.T) {
	if got := classifyZookeeperUnauthorizedFailure(fakeNetError{message: "i/o timeout", timeout: true}); got != result.ErrorCodeTimeout {
		t.Fatalf("expected timeout, got %q", got)
	}
	if got := classifyZookeeperUnauthorizedFailure(errors.New("unexpected zookeeper response")); got != result.ErrorCodeInsufficientConfirmation {
		t.Fatalf("expected insufficient_confirmation, got %q", got)
	}
}
