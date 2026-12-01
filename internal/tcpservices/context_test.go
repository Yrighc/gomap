package tcpservices

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestTLSProbeCancellationDuringHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, closed := make(chan struct{}), make(chan struct{})
	port := startProbeCancelListener(t, func(conn net.Conn) {
		defer close(closed)
		buf := make([]byte, 4096)
		if _, err := conn.Read(buf); err == nil {
			close(started) // 收到 ClientHello，但不回复，握手仍在等待。
		}
		_, _ = io.Copy(io.Discard, conn)
	})
	done := make(chan error, 1)
	go func() {
		_, err := tlsReadWithProbeContext(ctx, "127.0.0.1", "", port, make([]byte, 4096), 10*time.Second, false, nil, func(string, string) {
			t.Error("incomplete TLS handshake must not publish evidence")
		})
		done <- err
	}()
	waitProbeCancelSignal(t, started)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled TLS handshake returned success")
		}
	case <-time.After(time.Second):
		t.Fatal("TLS handshake ignored cancellation")
	}
	waitProbeCancelSignal(t, closed)
}

func TestTLSProbeCancellationRetainsConfirmedEvidence(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	host, port := testEndpoint(t, server.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	confirmed := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := tlsReadWithProbeContext(ctx, host, "", port, make([]byte, 4096), 10*time.Second, false, nil, func(subject, _ string) {
			if subject == "" {
				t.Error("successful TLS handshake lost certificate")
			}
			close(confirmed)
		})
		done <- err
	}()
	waitProbeCancelSignal(t, confirmed)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled application read returned success")
		}
	case <-time.After(time.Second):
		t.Fatal("TLS application read ignored cancellation")
	}
}

func TestPlainProbeCancellationStopsApplicationRead(t *testing.T) {
	started, closed := make(chan struct{}), make(chan struct{})
	port := startProbeCancelListener(t, func(conn net.Conn) {
		defer close(closed)
		request := make([]byte, 4)
		if _, err := io.ReadFull(conn, request); err == nil {
			close(started)
		}
		_, _ = io.Copy(io.Discard, conn)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tcpReadWithProbe(ctx, "127.0.0.1", port, make([]byte, 4096), 10*time.Second, []byte("test"))
	}()
	waitProbeCancelSignal(t, started)
	cancel()
	waitProbeCancelSignal(t, done)
	waitProbeCancelSignal(t, closed)
}

func TestWebProbeCancellationClosesOwnConnection(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(strconv.FormatBool(useTLS), func(t *testing.T) {
			started, closed := make(chan struct{}), make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				<-r.Context().Done()
				close(closed)
			}))
			if useTLS {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			defer server.CloseClientConnections()
			host, port := testEndpoint(t, server.URL)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				httpRequestFallback(ctx, host, "", port, 10*time.Second, make([]byte, 4096), useTLS, nil)
			}()
			waitProbeCancelSignal(t, started)
			cancel()
			waitProbeCancelSignal(t, done)
			waitProbeCancelSignal(t, closed)
		})
	}
}

func waitProbeCancelSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("probe did not reach the expected state")
	}
}

func startProbeCancelListener(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	acceptDone := make(chan struct{})
	var mu sync.Mutex
	var conns []net.Conn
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
				handle(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
	return ln.Addr().(*net.TCPAddr).Port
}
