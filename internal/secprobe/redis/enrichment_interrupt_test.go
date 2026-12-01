package redis_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yrighc/gomap/internal/secprobe/core"
	redisprobe "github.com/yrighc/gomap/internal/secprobe/redis"
	"github.com/yrighc/gomap/pkg/secprobe/result"
)

func TestRedisEnrichInterruptsSilentInfo(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("deadline=%v", deadline), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			ready, peerClosed := make(chan struct{}), make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					peerClosed <- err
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				r := bufio.NewReader(conn)
				for {
					args, err := readEnrichmentRESPCommand(r)
					if err != nil {
						peerClosed <- err
						return
					}
					if strings.EqualFold(args[0], "info") {
						close(ready)
						_, err = io.Copy(io.Discard, r)
						peerClosed <- err
						return
					}
					response := "+OK\r\n"
					if strings.EqualFold(args[0], "hello") {
						response = "-ERR unknown command 'hello'\r\n"
					}
					if _, err = io.WriteString(conn, response); err != nil {
						peerClosed <- err
						return
					}
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			timeout := 3 * time.Second
			if deadline {
				timeout = 150 * time.Millisecond
			}
			port := ln.Addr().(*net.TCPAddr).Port
			done := make(chan core.SecurityResult, 1)
			go func() {
				done <- redisprobe.Enrich(ctx, core.SecurityResult{Target: "127.0.0.1", Port: port, Success: true, Status: result.StatusMatched}, core.CredentialProbeOptions{Timeout: timeout})
			}()
			select {
			case <-ready:
			case err := <-peerClosed:
				t.Fatalf("fixture initialization: %v", err)
			case <-time.After(time.Second):
				t.Fatal("INFO not received")
			}
			if !deadline {
				cancel()
			}
			select {
			case got := <-done:
				if !got.Success || got.Status != result.StatusMatched || got.Enrichment["error"] == nil {
					t.Fatalf("invalid enrichment result: %+v", got)
				}
			case <-time.After(time.Second):
				t.Fatal("enrichment did not exit on cancellation/budget expiry")
			}
			select {
			case err := <-peerClosed:
				if err != nil {
					t.Fatalf("expected clean peer close, got %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("enrichment connection still open")
			}
		})
	}
}

func readEnrichmentRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected RESP array: %q", line)
	}
	n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil || n <= 0 || n > 16 {
		return nil, fmt.Errorf("invalid RESP argument count: %q", line)
	}
	args := make([]string, n)
	for i := range args {
		line, err = r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(line, "$") {
			return nil, fmt.Errorf("expected bulk string: %q", line)
		}
		size, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || size < 0 || size > 1024 {
			return nil, fmt.Errorf("invalid RESP bulk size: %q", line)
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:size])
	}
	return args, nil
}
