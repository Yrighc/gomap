package separate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"
)

// fixture 只接受一次本地连接；清理会关闭监听、连接并等待服务端退出。
func cancellationFixture(t *testing.T, serve func(net.Conn, chan<- struct{}) error) (int, <-chan struct{}, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	result := make(chan error, 1)
	accepted := make(chan net.Conn, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		accepted <- conn
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		result <- serve(conn, ready)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case conn := <-accepted:
			_ = conn.Close()
		case <-done:
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("fixture goroutine did not exit")
		}
	})
	return listener.Addr().(*net.TCPAddr).Port, ready, result
}

func waitFixtureReady(t *testing.T, ready <-chan struct{}, result <-chan error) {
	t.Helper()
	select {
	case <-ready:
	case err := <-result:
		t.Fatalf("fixture exited before cancellation point: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not reach cancellation point")
	}
}

func waitProbe(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled probe did not return promptly")
	}
}

func waitPeerClosed(t *testing.T, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("peer did not observe connection close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("owned connection remained open after probe returned")
	}
}

func awaitPeerEOF(conn net.Conn) error {
	_, err := io.Copy(io.Discard, conn)
	// 取消可能在客户端消费 fixture 的部分响应前发生；TCP Close 此时允许 RST。
	if errors.Is(err, syscall.ECONNRESET) {
		return nil
	}
	return err
}

func readDNSQuery(conn net.Conn) error {
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return err
	}
	_, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint16(size[:])))
	return err
}

func readClientHello(conn net.Conn) error {
	var header [5]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	_, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint16(header[3:])))
	return err
}

func TestProtocolReadCancellation(t *testing.T) {
	tests := []struct {
		name  string
		probe func(context.Context, string, int) string
		setup func(net.Conn) error
	}{
		{"DNS length io.ReadFull", ParseDNSContext, readDNSQuery},
		{"DNS body io.ReadFull", ParseDNSContext, func(conn net.Conn) error {
			if err := readDNSQuery(conn); err != nil {
				return err
			}
			_, err := conn.Write([]byte{0, 12, 0}) // 声明 12 字节，只发一个字节。
			return err
		}},
		{"PPTP response", func(ctx context.Context, ip string, port int) string {
			value, _ := SendPPTPRequestContext(ctx, ip, port)
			return value
		}, func(conn net.Conn) error {
			_, err := io.CopyN(io.Discard, conn, 156)
			return err
		}},
		{"RDP negotiation", func(ctx context.Context, ip string, port int) string {
			return RdpSSLParseContext(ctx, ip, port, nil)
		}, func(conn net.Conn) error {
			_, err := io.CopyN(io.Discard, conn, 47)
			return err
		}},
		{"RDP utls handshake", func(ctx context.Context, ip string, port int) string {
			return RdpSSLParseContext(ctx, ip, port, nil)
		}, func(conn net.Conn) error {
			if _, err := io.CopyN(io.Discard, conn, 47); err != nil {
				return err
			}
			if _, err := conn.Write([]byte{3, 0}); err != nil {
				return err
			}
			return readClientHello(conn)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, ready, result := cancellationFixture(t, func(conn net.Conn, ready chan<- struct{}) error {
				if err := tt.setup(conn); err != nil {
					return err
				}
				close(ready)
				return awaitPeerEOF(conn)
			})
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			done := make(chan struct{})
			go func() {
				defer close(done)
				tt.probe(ctx, "127.0.0.1", port)
			}()
			waitFixtureReady(t, ready, result)
			cancel()
			waitProbe(t, done)
			waitPeerClosed(t, result)
		})
	}
}

func TestTelnetContinuousOutputCancellation(t *testing.T) {
	port, ready, result := cancellationFixture(t, func(conn net.Conn, ready chan<- struct{}) error {
		if _, err := conn.Write([]byte("still waiting\r\n")); err != nil {
			return err
		}
		close(ready)
		for {
			if _, err := conn.Write([]byte("still waiting\r\n")); err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					return err
				}
				return nil // 持续输出只能由客户端关闭打断，不能等待读超时。
			}
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ParseTelnetContext(ctx, "127.0.0.1", port)
	}()
	waitFixtureReady(t, ready, result)
	cancel()
	waitProbe(t, done)
	waitPeerClosed(t, result)
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	config := server.TLS.Clone()
	server.Close()
	return config
}

func TestTLSCancellation(t *testing.T) {
	config := testTLSConfig(t)
	tests := []struct {
		name    string
		probe   func(context.Context, string, int) string
		command string
	}{
		{"HTTPS", func(ctx context.Context, ip string, port int) string {
			value, _ := ParseHTTPSContext(ctx, ip, port)
			return value
		}, ""},
		{"HTTPS SNI", func(ctx context.Context, ip string, port int) string {
			value, _ := ParseHTTPSWithServerNameContext(ctx, ip, port, "localhost")
			return value
		}, ""},
		{"SMTP", func(ctx context.Context, ip string, port int) string {
			return ParseSMTPStartTLSContext(ctx, ip, port, nil)
		}, "EHLO test.com\r\n"},
		{"IMAP", func(ctx context.Context, ip string, port int) string {
			return ParseIMapStartTLSContext(ctx, ip, port, nil)
		}, "a1 CAPABILITY\r\n"},
		{"POP3", func(ctx context.Context, ip string, port int) string {
			return ParsePop3StartTLSContext(ctx, ip, port, nil)
		}, "STLS\r\n\r\n"},
	}
	for _, tt := range tests {
		for _, handshake := range []bool{false, true} {
			if handshake && tt.command == "" {
				continue
			}
			t.Run(fmt.Sprintf("%s/handshaken=%t", tt.name, handshake), func(t *testing.T) {
				port, ready, result := cancellationFixture(t, func(raw net.Conn, ready chan<- struct{}) error {
					var conn net.Conn = raw
					if handshake {
						secure := tls.Server(raw, config)
						if err := secure.Handshake(); err != nil {
							return err
						}
						conn = secure
						command := make([]byte, len(tt.command))
						if _, err := io.ReadFull(conn, command); err != nil {
							return err
						}
						if string(command) != tt.command {
							return fmt.Errorf("unexpected command %q", command)
						}
					} else if err := readClientHello(raw); err != nil {
						return err
					}
					close(ready)
					return awaitPeerEOF(conn)
				})
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				done := make(chan struct{})
				go func() {
					defer close(done)
					tt.probe(ctx, "127.0.0.1", port)
				}()
				waitFixtureReady(t, ready, result)
				cancel()
				waitProbe(t, done)
				waitPeerClosed(t, result)
			})
		}
	}
}

func TestTLSHandshakeObserverPreservesMultipleDNSNames(t *testing.T) {
	var dns string
	reportTLSHandshake([]*x509.Certificate{{DNSNames: []string{"a.example", "b.example"}}}, func(_, value string) { dns = value })
	// assetprobe 的证书转换按逗号拆分，不能把多个 SAN 拼成一个名称。
	if dns != "a.example,b.example" {
		t.Fatalf("unexpected TLS DNS names: %q", dns)
	}
}

func TestTLSServiceCancellationKeepsHandshakeEvidence(t *testing.T) {
	config := testTLSConfig(t)
	tests := []struct {
		name    string
		probe   func(context.Context, string, int, func(string, string)) string
		command string
	}{
		{"SMTP", ParseSMTPStartTLSContext, "EHLO test.com\r\n"},
		{"IMAP", ParseIMapStartTLSContext, "a1 CAPABILITY\r\n"},
		{"POP3", ParsePop3StartTLSContext, "STLS\r\n\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, ready, result := cancellationFixture(t, func(raw net.Conn, ready chan<- struct{}) error {
				conn := tls.Server(raw, config)
				if err := conn.Handshake(); err != nil {
					return err
				}
				command := make([]byte, len(tt.command))
				if _, err := io.ReadFull(conn, command); err != nil {
					return err
				}
				if string(command) != tt.command {
					return fmt.Errorf("unexpected command %q", command)
				}
				close(ready)
				return awaitPeerEOF(conn)
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var subject, banner string
			var observations int
			done := make(chan struct{})
			go func() {
				defer close(done)
				banner = tt.probe(ctx, "127.0.0.1", port, func(s, _ string) { subject = s; observations++ })
			}()
			waitFixtureReady(t, ready, result)
			cancel()
			waitProbe(t, done)
			if banner != "" || subject == "" || observations != 1 {
				t.Fatalf("canceled application read lost TLS evidence: banner=%q subject=%q observations=%d", banner, subject, observations)
			}
			waitPeerClosed(t, result)
		})
	}
}

func TestRDPSuccessClosesOwnedConnection(t *testing.T) {
	config := testTLSConfig(t)
	port, _, result := cancellationFixture(t, func(raw net.Conn, _ chan<- struct{}) error {
		if _, err := io.CopyN(io.Discard, raw, 47); err != nil {
			return err
		}
		if _, err := raw.Write([]byte{3, 0}); err != nil {
			return err
		}
		secure := tls.Server(raw, config)
		if err := secure.Handshake(); err != nil {
			return err
		}
		return awaitPeerEOF(secure)
	})
	var subject string
	if info, err := detectRDPOverSSL(context.Background(), "127.0.0.1", port, func(s, _ string) { subject = s }); err != nil || info == "" {
		t.Fatalf("RDP handshake failed: info=%q err=%v", info, err)
	}
	if subject == "" {
		t.Fatal("RDP handshake did not publish TLS evidence")
	}
	waitPeerClosed(t, result)
}
