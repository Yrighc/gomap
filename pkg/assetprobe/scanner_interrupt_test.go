package assetprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yrighc/gomap/config/common"
)

// 拨号 seam 仅用于阻塞可控的本地替身，不向不存在的地址发送探针。
func TestTCPScanInterruptWaitsForDialExit(t *testing.T) {
	for _, batch := range []bool{false, true} {
		for _, phase := range []string{"discovery_only", "discovery_with_fingerprint", "fingerprint_dial"} {
			t.Run(fmt.Sprintf("batch=%t/%s", batch, phase), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var releaseOnce sync.Once
				unblock := func() { releaseOnce.Do(func() { close(release) }) }
				defer unblock()
				var calls atomic.Int32
				oldDial := tcpDialContext
				t.Cleanup(func() { tcpDialContext = oldDial })
				tcpDialContext = func(ctx context.Context, _ string, _ time.Duration) (net.Conn, error) {
					call := calls.Add(1)
					if phase == "fingerprint_dial" && call == 1 {
						conn, peer := net.Pipe()
						_ = peer.Close()
						return conn, nil
					}
					if call > 2 || (phase != "fingerprint_dial" && call > 1) {
						return nil, errors.New("unexpected additional dial")
					}
					close(started)
					<-ctx.Done()
					close(canceled)
					<-release // 模拟底层退出清理；外层不得抢先释放执行槽。
					return nil, ctx.Err()
				}
				scanner := newInterruptTestScanner(t)
				done := make(chan error, 1)
				go func() { done <- runInterruptTestScan(scanner, ctx, batch, 12345, phase == "discovery_only") }()
				awaitPortSignal(t, started)
				cancel()
				awaitPortSignal(t, canceled)
				select {
				case err := <-done:
					t.Fatalf("returned before dial cleanup: %v", err)
				default:
				}
				unblock()
				if err := awaitPortError(t, done); !errors.Is(err, context.Canceled) {
					t.Fatalf("want context.Canceled, got %v", err)
				}
				wantCalls := int32(1)
				if phase == "fingerprint_dial" {
					wantCalls = 2
				}
				if calls.Load() != wantCalls {
					t.Fatalf("unexpected dials after cancellation: %d", calls.Load())
				}
			})
		}
	}
}

func TestTCPScanInterruptClosesPassiveReadAndKeepsOtherScan(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprintf("batch=%t", batch), func(t *testing.T) {
			ctxA, cancelA := context.WithCancel(context.Background())
			ctxB, cancelB := context.WithCancel(context.Background())
			defer cancelA()
			defer cancelB()
			readA, readB := make(chan struct{}), make(chan struct{})
			releaseB := make(chan struct{})
			var releaseOnce sync.Once
			unblockB := func() { releaseOnce.Do(func() { close(releaseB) }) }
			defer unblockB()
			portA, _ := startInterruptTCPFixture(t, false, nil)
			portB, _ := startInterruptTCPFixture(t, false, releaseB)
			oldDial := tcpDialContext
			t.Cleanup(func() { tcpDialContext = oldDial })
			var mu sync.Mutex
			var ownedA []*interruptObservedConn
			var onceA, onceB sync.Once
			tcpDialContext = func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
				conn, err := oldDial(ctx, address, timeout)
				if err != nil {
					return nil, err
				}
				observed := &interruptObservedConn{Conn: conn}
				if ctx == ctxA {
					observed.onRead = func() { onceA.Do(func() { close(readA) }) }
					mu.Lock()
					ownedA = append(ownedA, observed)
					mu.Unlock()
				} else {
					observed.onRead = func() { onceB.Do(func() { close(readB) }) }
				}
				return observed, nil
			}
			scanner := newInterruptTestScanner(t)
			doneA, doneB := make(chan error, 1), make(chan error, 1)
			go func() { doneA <- runInterruptTestScan(scanner, ctxA, batch, portA, false) }()
			go func() { doneB <- runInterruptTestScan(scanner, ctxB, batch, portB, false) }()
			awaitPortSignal(t, readA)
			awaitPortSignal(t, readB)
			cancelA()
			if err := awaitPortError(t, doneA); !errors.Is(err, context.Canceled) {
				t.Fatalf("scan A: %v", err)
			}
			mu.Lock()
			for _, conn := range ownedA {
				if !conn.closed.Load() {
					t.Error("scan returned before closing its connection")
				}
			}
			mu.Unlock()
			if ctxB.Err() != nil {
				t.Fatalf("scan A canceled scan B: %v", ctxB.Err())
			}
			select {
			case err := <-doneB:
				t.Fatalf("scan B should still be reading: %v", err)
			default:
			}
			unblockB()
			if err := awaitPortError(t, doneB); err != nil {
				t.Fatalf("unaffected scan B: %v", err)
			}
		})
	}
}

func TestTCPBatchInterruptClosesAllActiveTargets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	port, closed := startInterruptTCPFixture(t, false, nil)
	oldDial := tcpDialContext
	t.Cleanup(func() { tcpDialContext = oldDial })
	started := make(chan struct{}, 2)
	var mu sync.Mutex
	var owned []*interruptObservedConn
	tcpDialContext = func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
		conn, err := oldDial(ctx, address, timeout)
		if err != nil {
			return nil, err
		}
		var once sync.Once
		observed := &interruptObservedConn{Conn: conn, onRead: func() { once.Do(func() { started <- struct{}{} }) }}
		mu.Lock()
		owned = append(owned, observed)
		mu.Unlock()
		return observed, nil
	}
	scanner := newInterruptTestScanner(t)
	done := make(chan error, 1)
	go func() {
		_, err := scanner.ScanTargets(ctx, []string{"127.0.0.1", "localhost"}, ScanCommonOptions{
			Ports: []int{port}, PortConcurrency: 2, HostDiscovery: HostDiscoveryOptions{Disabled: true},
		})
		done <- err
	}()
	awaitPortSignal(t, started)
	awaitPortSignal(t, started)
	cancel()
	if err := awaitPortError(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("batch: %v", err)
	}
	mu.Lock()
	for _, conn := range owned {
		if !conn.closed.Load() {
			t.Error("batch returned before closing an active target connection")
		}
	}
	mu.Unlock()
	closed()
}

func TestTCPFingerprintBudgetClosesAllProbeConnections(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%t", useTLS), func(t *testing.T) {
			// 原实现到达 8s 下限后只返回，TLS/主动探针仍可能继续运行。
			port, closed := startInterruptTCPFixture(t, useTLS, nil)
			conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			observed := &interruptObservedConn{Conn: conn}
			_ = newInterruptTestScanner(t)
			// 随机端口也安排一个明确的无害探针，避免规则表是否收录该端口影响预算测试。
			old, exists := common.NmapData.PortToProbes[port]
			common.NmapData.PortToProbes[port] = []common.MapValue{{Protocol: "TCP", ProbeBytes: `GET / HTTP/1.0\r\n\r\n`}}
			t.Cleanup(func() {
				if exists {
					common.NmapData.PortToProbes[port] = old
				} else {
					delete(common.NmapData.PortToProbes, port)
				}
			})
			type outcome struct {
				subject, service string
				timedOut         bool
			}
			done := make(chan outcome, 1)
			go func() {
				_, subject, _, service, _, timedOut := detectTCPServiceWithBudget(context.Background(), "127.0.0.1", "", port, observed, true, time.Millisecond)
				done <- outcome{subject, service, timedOut}
			}()
			select {
			case result := <-done:
				if !result.timedOut || !observed.closed.Load() {
					t.Fatalf("budget must close the passive connection before returning: result=%+v closed=%t", result, observed.closed.Load())
				}
				if useTLS && (result.service != "unknown/ssl" || result.subject == "") {
					t.Fatalf("budget lost confirmed TLS evidence: %+v", result)
				}
			case <-time.After(11 * time.Second):
				t.Fatal("fingerprint failed to exit at its budget")
			}
			// 不主动关闭已接受的连接；验证被动/TLS/明文探针自行关闭后服务端自然读到 EOF。
			closed()
		})
	}
}

func TestTCPScanTargetsCanceledBeforeExpansion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := newInterruptTestScanner(t).ScanTargets(ctx, []string{"198.51.100.0/24"}, ScanCommonOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation before CIDR expansion, got %v", err)
	}
}

type interruptObservedConn struct {
	net.Conn
	onRead func()
	closed atomic.Bool
}

func (c *interruptObservedConn) Read(buf []byte) (int, error) {
	if c.onRead != nil {
		c.onRead()
	}
	return c.Conn.Read(buf)
}

func (c *interruptObservedConn) Close() error {
	err := c.Conn.Close()
	c.closed.Store(true)
	return err
}

func newInterruptTestScanner(t *testing.T) *Scanner {
	t.Helper()
	scanner, err := NewScanner(Options{Timeout: time.Second, PortConcurrency: 1, DisableWeakPassword: true, DisableLogging: true})
	if err != nil {
		t.Fatal(err)
	}
	return scanner
}

func runInterruptTestScan(scanner *Scanner, ctx context.Context, batch bool, port int, disableFingerprint bool) error {
	if batch {
		_, err := scanner.ScanTargets(ctx, []string{"127.0.0.1"}, ScanCommonOptions{
			Ports: []int{port}, DisableServiceFingerprint: disableFingerprint,
			HostDiscovery: HostDiscoveryOptions{Disabled: true},
		})
		return err
	}
	_, err := scanner.Scan(ctx, ScanRequest{
		Target: "127.0.0.1", Ports: []int{port}, DisableServiceFingerprint: disableFingerprint,
		HostDiscovery: HostDiscoveryOptions{Disabled: true},
	})
	return err
}

func awaitPortSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fixture signal")
	}
}

func awaitPortError(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not exit promptly")
		return nil
	}
}

// 返回的确认函数不主动关闭已接受的连接，用于证明探针自行关闭；Cleanup 仅负责失败兜底。
func startInterruptTCPFixture(t *testing.T, useTLS bool, bannerGate <-chan struct{}) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if useTLS {
		certServer := httptest.NewTLSServer(http.NotFoundHandler())
		config := certServer.TLS.Clone()
		certServer.Close()
		ln = tls.NewListener(ln, config)
	}
	stop := make(chan struct{})
	acceptDone := make(chan struct{})
	var mu sync.Mutex
	var conns []net.Conn
	var workers sync.WaitGroup
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				if bannerGate != nil {
					select {
					case <-bannerGate:
						_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.6\r\n")
					case <-stop:
						return
					}
				}
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	t.Cleanup(func() {
		close(stop)
		_ = ln.Close()
		<-acceptDone
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
	return ln.Addr().(*net.TCPAddr).Port, func() {
		_ = ln.Close()
		<-acceptDone
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		awaitPortSignal(t, done)
	}
}
