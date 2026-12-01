package postgresql_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/yrighc/gomap/internal/secprobe/core"
	postgresqlprobe "github.com/yrighc/gomap/internal/secprobe/postgresql"
	"github.com/yrighc/gomap/pkg/secprobe/result"
)

func TestPostgreSQLEnrichInterruptsSilentStartupAndQuery(t *testing.T) {
	for _, scenario := range []struct {
		stage    string
		deadline bool
	}{{"startup", false}, {"startup", true}, {"query", false}, {"query", true}} {
		t.Run(fmt.Sprintf("%s/deadline=%v", scenario.stage, scenario.deadline), func(t *testing.T) {
			deadline := scenario.deadline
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
				var header [4]byte
				if _, err = io.ReadFull(conn, header[:]); err != nil {
					peerClosed <- err
					return
				}
				size := binary.BigEndian.Uint32(header[:])
				if size < 4 || size > 4096 {
					peerClosed <- fmt.Errorf("invalid startup length: %d", size)
					return
				}
				if _, err = io.CopyN(io.Discard, conn, int64(size)-4); err != nil {
					peerClosed <- err
					return
				}
				if scenario.stage == "query" {
					// trust-auth + ReadyForQuery；不连接任何真实数据库。
					if _, err = conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0, 'Z', 0, 0, 0, 5, 'I'}); err != nil {
						peerClosed <- err
						return
					}
					var queryHeader [5]byte
					if _, err = io.ReadFull(conn, queryHeader[:]); err != nil {
						peerClosed <- err
						return
					}
					querySize := binary.BigEndian.Uint32(queryHeader[1:])
					if queryHeader[0] != 'Q' || querySize < 4 || querySize > 4096 {
						peerClosed <- fmt.Errorf("unexpected query header: %v", queryHeader)
						return
					}
					if _, err = io.CopyN(io.Discard, conn, int64(querySize)-4); err != nil {
						peerClosed <- err
						return
					}
				}
				close(ready)
				_, err = io.Copy(io.Discard, conn)
				peerClosed <- err
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			timeout := 3 * time.Second
			if deadline {
				timeout = 150 * time.Millisecond
			}
			done := make(chan core.SecurityResult, 1)
			go func() {
				done <- postgresqlprobe.Enrich(ctx, core.SecurityResult{Target: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Username: "fixture", Success: true, Status: result.StatusMatched}, core.CredentialProbeOptions{Timeout: timeout})
			}()
			select {
			case <-ready:
			case err := <-peerClosed:
				t.Fatalf("fixture initialization: %v", err)
			case <-time.After(time.Second):
				t.Fatal("startup not received")
			}
			if !deadline {
				cancel()
			}
			select {
			case got := <-done:
				if !got.Success || got.Status != result.StatusMatched || got.Enrichment["error"] == nil {
					t.Fatalf("invalid enrichment result: %+v", got)
				}
			case <-time.After(700 * time.Millisecond):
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
