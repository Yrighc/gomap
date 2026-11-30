package secprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/engine"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

// Parse quoted endpoint values without treating their contents as log fields.
var diagnosticTestField = regexp.MustCompile(`([a-z_]+)=("(?:[^"\\]|\\.)*"|[^ ]+)`)
var diagnosticTestMilliseconds = regexp.MustCompile(`^[0-9]+\.[0-9]{3}$`)

func diagnosticTestEvents(t *testing.T, log string, event string) []map[string]string {
	t.Helper()
	var events []map[string]string
	for _, line := range strings.Split(strings.TrimSuffix(log, "\n"), "\n") {
		if !strings.HasPrefix(line, "[secprobe] ") {
			t.Fatalf("invalid diagnostic line: %q", line)
		}
		fields := make(map[string]string)
		for _, match := range diagnosticTestField.FindAllStringSubmatch(line, -1) {
			if _, exists := fields[match[1]]; exists {
				t.Errorf("duplicate field %q: %s", match[1], line)
				// Preserve the first value so remaining assertions still check
				// dictionary totals rather than the conflicting result counter.
				continue
			}
			fields[match[1]] = match[2]
			if strings.HasSuffix(match[1], "_ms") && !diagnosticTestMilliseconds.MatchString(match[2]) {
				t.Errorf("time must have exactly three decimals: %s=%s", match[1], match[2])
			}
		}
		switch fields["event"] {
		case "auth_start", "auth_end", "auth_summary", "credential_list":
		default:
			t.Fatalf("unexpected event: %s", line)
		}
		if fields["event"] == event {
			events = append(events, fields)
		}
	}
	return events
}

func diagnosticTestFields(t *testing.T, got, want map[string]string) {
	t.Helper()
	for key, value := range want {
		if got[key] != value {
			t.Errorf("%s = %q, want %q (fields=%v)", key, got[key], value, got)
		}
	}
}

func diagnosticTestSummary(t *testing.T, log string) map[string]string {
	t.Helper()
	events := diagnosticTestEvents(t, log, "auth_summary")
	if len(events) != 1 {
		t.Fatalf("got %d summaries, want 1: %s", len(events), log)
	}
	return events[0]
}

func diagnosticTestCandidate() SecurityCandidate {
	return SecurityCandidate{Target: "diagnostic.test", ResolvedIP: "192.0.2.1", Port: 22, Service: "ssh"}
}

func diagnosticTestCredentials() []Credential {
	return []Credential{
		{Username: "private-user", Password: "private-password-one"},
		{Username: "private-user", Password: "private-password-two"},
		{Username: "private-user", Password: "private-password-three"},
	}
}

func TestDiagnosticsRunProviderOverlap(t *testing.T) {
	for _, concurrency := range []int{3, 1} {
		t.Run(fmt.Sprintf("concurrency_%d", concurrency), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var log bytes.Buffer
			var calls atomic.Int32
			barrier := make(chan struct{})
			reg := NewRegistry()
			reg.RegisterAtomicCredential("ssh", stubAtomicAuthenticator(func(ctx context.Context, _ strategy.Target, _ strategy.Credential) registrybridge.Attempt {
				n := calls.Add(1)
				if concurrency == 3 {
					if n == 3 {
						close(barrier)
					}
					select {
					case <-barrier:
					case <-ctx.Done():
						return registrybridge.Attempt{Result: result.Attempt{ErrorCode: result.ErrorCodeTimeout}}
					}
				}
				// Only ensure positive rounded milliseconds; assert no timing threshold
				// or throughput ratio. Overlap is forced by the provider barrier.
				time.Sleep(time.Millisecond)
				return registrybridge.Attempt{Result: result.Attempt{ErrorCode: result.ErrorCodeAuthentication}}
			}))
			out := RunWithRegistry(ctx, reg, []SecurityCandidate{diagnosticTestCandidate()}, CredentialProbeOptions{
				Concurrency: concurrency, PerTargetConcurrency: concurrency,
				Timeout: 5 * time.Second, Credentials: diagnosticTestCredentials(), DiagnosticWriter: &log,
			})
			if calls.Load() != 3 || len(out.Results) != 1 || out.Results[0].Status != StatusCompleted || out.Results[0].Success || out.Results[0].ErrorCode != "" {
				t.Fatalf("calls=%d, result=%+v", calls.Load(), out)
			}
			summary := diagnosticTestSummary(t, log.String())
			diagnosticTestFields(t, summary, map[string]string{
				"status": string(out.Results[0].Status), "loaded": "true", "credentials": "3",
				"started": "3", "finished": "3", "peak": strconv.Itoa(concurrency), "count_authentication": "3",
			})
			for _, key := range []string{"auth_wall_ms", "auth_total_ms", "avg_ms", "min_ms", "max_ms"} {
				value, err := strconv.ParseFloat(summary[key], 64)
				if err != nil || value <= 0 {
					t.Errorf("%s must be positive, got %q (%v)", key, summary[key], err)
				}
			}
			for _, event := range []string{"auth_start", "auth_end"} {
				events := diagnosticTestEvents(t, log.String(), event)
				if len(events) != 3 {
					t.Fatalf("%s count=%d, want 3", event, len(events))
				}
				seen := map[string]bool{}
				for _, fields := range events {
					seen[fields["attempt"]] = true
				}
				if !reflect.DeepEqual(seen, map[string]bool{"1": true, "2": true, "3": true}) {
					t.Errorf("%s attempt IDs=%v", event, seen)
				}
			}
			lists := diagnosticTestEvents(t, log.String(), "credential_list")
			if len(lists) != 1 {
				t.Fatalf("credential_list count=%d", len(lists))
			}
			diagnosticTestFields(t, lists[0], map[string]string{"loaded": "true", "credentials": "3"})
		})
	}
}

func TestDiagnosticsResultClassesAndSecrets(t *testing.T) {
	const user = "SECRET-USERNAME"
	const password = "SECRET-PASSWORD"
	const evidence = "SECRET-EVIDENCE"
	const rawError = "SECRET-RAW-ERROR\n[secprobe] event=forged"
	const evilCode = "evil-secret-in-ErrorCode\n[secprobe] event=forged"
	cases := []struct {
		name    string
		code    result.ErrorCode
		success bool
	}{
		{"authentication", result.ErrorCodeAuthentication, false},
		{"success", result.ErrorCode(evilCode), true},
		{"timeout", result.ErrorCodeTimeout, false},
		{"canceled", result.ErrorCodeCanceled, false},
		{"connection", result.ErrorCodeConnection, false},
		{"insufficient_confirmation", result.ErrorCodeInsufficientConfirmation, false},
		{"credentials", result.ErrorCodeCredentials, false},
		{"configuration", result.ErrorCodeConfiguration, false},
		{"unspecified", "", false},
		{"other", result.ErrorCode(evilCode), false},
	}
	reg := NewRegistry()
	byHost := make(map[string]result.Attempt)
	var candidates []SecurityCandidate
	for i, tc := range cases {
		candidate := diagnosticTestCandidate()
		candidate.Target = tc.name
		candidate.Port += i
		candidates = append(candidates, candidate)
		byHost[tc.name] = result.Attempt{
			Success: tc.success, ErrorCode: tc.code, Error: rawError,
			Username: user, Password: password, Evidence: evidence,
		}
	}
	var calls atomic.Int32
	reg.RegisterAtomicCredential("ssh", stubAtomicAuthenticator(func(_ context.Context, target strategy.Target, _ strategy.Credential) registrybridge.Attempt {
		calls.Add(1)
		return registrybridge.Attempt{Result: byHost[target.Host]}
	}))
	var log bytes.Buffer
	opts := CredentialProbeOptions{
		Concurrency: 3, PerTargetConcurrency: 1, StopOnSuccess: true,
		Credentials: []Credential{{Username: user, Password: password}}, DiagnosticWriter: &log,
	}
	out := RunWithRegistry(context.Background(), reg, candidates, opts)
	if calls.Load() != int32(len(cases)) || len(out.Results) != len(cases) {
		t.Fatalf("calls=%d results=%d, want %d", calls.Load(), len(out.Results), len(cases))
	}
	summaries := diagnosticTestEvents(t, log.String(), "auth_summary")
	ends := diagnosticTestEvents(t, log.String(), "auth_end")
	if len(summaries) != len(cases) || len(ends) != len(cases) {
		t.Fatalf("summary/end count=%d/%d, want %d", len(summaries), len(ends), len(cases))
	}
	endClasses := make(map[string]string)
	for _, fields := range ends {
		endClasses[fields["candidate"]] = fields["class"]
	}
	for i, tc := range cases {
		fields := summaries[i]
		diagnosticTestFields(t, fields, map[string]string{
			"candidate": strconv.Itoa(i + 1), "target": strconv.Quote(tc.name),
			"status": string(out.Results[i].Status), "credentials": "1", "started": "1", "finished": "1",
		})
		for _, class := range cases {
			want := "0"
			if class.name == tc.name {
				want = "1"
			}
			diagnosticTestFields(t, fields, map[string]string{"count_" + class.name: want})
		}
		if got := endClasses[strconv.Itoa(i+1)]; got != tc.name {
			t.Errorf("candidate %d end class=%q, want %q", i+1, got, tc.name)
		}
	}
	for _, secret := range []string{user, password, evidence, "SECRET-RAW-ERROR", "evil-secret-in-ErrorCode", "forged"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("diagnostics leaked %q: %s", secret, log.String())
		}
	}
	encoded, err := out.ToJSON(false)
	if err != nil {
		t.Fatal(err)
	}
	var decoded RunResult
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	matched := decoded.Results[1]
	if !matched.Success || matched.Status != StatusMatched || matched.Username != user || matched.Password != password || matched.Evidence != evidence {
		t.Fatalf("JSON lost successful credential/evidence: %+v", matched)
	}
	opts.DiagnosticWriter = nil
	without := RunWithRegistry(context.Background(), reg, candidates, opts)
	if !reflect.DeepEqual(out, without) {
		t.Fatalf("diagnostics changed results:\nwith=%+v\nwithout=%+v", out, without)
	}
}

func TestDiagnosticsInterruptedSummaryCountsOnlyProviderCalls(t *testing.T) {
	for _, mode := range []string{"timeout", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			run := func(writer io.Writer) RunResult {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var calls atomic.Int32
				reg := NewRegistry()
				reg.RegisterAtomicCredential("ssh", stubAtomicAuthenticator(func(ctx context.Context, _ strategy.Target, _ strategy.Credential) registrybridge.Attempt {
					calls.Add(1)
					code := result.ErrorCodeTimeout
					if mode == "canceled" {
						cancel()
						code = result.ErrorCodeCanceled
					}
					<-ctx.Done()
					return registrybridge.Attempt{Result: result.Attempt{ErrorCode: code, Error: ctx.Err().Error()}}
				}))
				out := RunWithRegistry(ctx, reg, []SecurityCandidate{diagnosticTestCandidate()}, CredentialProbeOptions{
					Concurrency: 1, PerTargetConcurrency: 1, Timeout: time.Second,
					Credentials: diagnosticTestCredentials(), DiagnosticWriter: writer,
				})
				if calls.Load() != 1 || len(out.Results) != 1 {
					t.Fatalf("calls=%d, result=%+v", calls.Load(), out)
				}
				wantStatus := StatusInterrupted
				if mode == "canceled" {
					wantStatus = StatusCanceled
				}
				if out.Results[0].Status != wantStatus || string(out.Results[0].ErrorCode) != mode {
					t.Fatalf("unexpected %s result: %+v", mode, out)
				}
				return out
			}
			var log bytes.Buffer
			out := run(&log)
			diagnosticTestFields(t, diagnosticTestSummary(t, log.String()), map[string]string{
				"status": string(out.Results[0].Status), "credentials": "3", "loaded": "true",
				"started": "1", "finished": "1", "peak": "1", "count_" + mode: "1", "count_authentication": "0",
			})
			for _, event := range []string{"auth_start", "auth_end"} {
				if got := len(diagnosticTestEvents(t, log.String(), event)); got != 1 {
					t.Errorf("%s count=%d, want 1", event, got)
				}
			}
			if without := run(nil); !reflect.DeepEqual(out, without) {
				t.Fatalf("diagnostics changed %s results: with=%+v without=%+v", mode, out, without)
			}
		})
	}
}

func TestDiagnosticsAuthenticationPeak(t *testing.T) {
	base := time.Unix(1700000000, 0)
	interval := func(start, end time.Duration) authenticationInterval {
		return authenticationInterval{start: base.Add(start), end: base.Add(end)}
	}
	for _, tc := range []struct {
		name  string
		calls []authenticationInterval
		want  int
	}{
		{"empty", nil, 0},
		{"adjacent", []authenticationInterval{interval(0, time.Second), interval(time.Second, 2*time.Second)}, 1},
		{"out_of_order_ends", []authenticationInterval{interval(4*time.Second, 6*time.Second), interval(time.Second, 3*time.Second), interval(0, 10*time.Second)}, 2},
		{"triple_intersection", []authenticationInterval{interval(2*time.Second, 4*time.Second), interval(0, 6*time.Second), interval(time.Second, 5*time.Second)}, 3},
		{"zero_and_reversed", []authenticationInterval{interval(0, 0), interval(time.Second, 0)}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := authenticationPeak(tc.calls); got != tc.want {
				t.Fatalf("peak=%d, want %d", got, tc.want)
			}
		})
	}
}

func TestDiagnosticsSummaryExactDurations(t *testing.T) {
	base := time.Unix(1700000000, 0)
	for _, empty := range []bool{false, true} {
		t.Run(fmt.Sprintf("empty_%t", empty), func(t *testing.T) {
			var log bytes.Buffer
			d := newAuthenticationDiagnostics(&log)
			stats := &authenticationStats{
				target: strategy.Target{Host: "test\nquoted\"host", IP: "192.0.2.1", Port: 22, Protocol: "ssh"},
				loaded: true, total: 7, classes: map[string]int{},
			}
			want := map[string]string{
				"status": string(StatusCompleted), "credentials": "7", "started": "0", "finished": "0", "peak": "0",
				"auth_wall_ms": "0.000", "auth_total_ms": "0.000", "avg_ms": "0.000", "min_ms": "0.000", "max_ms": "0.000",
				"target": strconv.Quote(stats.target.Host),
			}
			if !empty {
				// Completion order differs from start order; durations are 2, 4.5, 5.75 ms.
				stats.calls = []authenticationInterval{
					{start: base.Add(1250 * time.Microsecond), end: base.Add(3250 * time.Microsecond)},
					{start: base, end: base.Add(4500 * time.Microsecond)},
					{start: base.Add(3 * time.Millisecond), end: base.Add(8750 * time.Microsecond)},
				}
				stats.started = 3
				stats.classes["authentication"] = 3
				for key, value := range map[string]string{
					"started": "3", "finished": "3", "peak": "3", "count_authentication": "3",
					"auth_wall_ms": "8.750", "auth_total_ms": "12.250", "avg_ms": "4.083", "min_ms": "2.000", "max_ms": "5.750",
				} {
					want[key] = value
				}
			}
			d.jobs = []*authenticationStats{stats}
			d.report([]engine.Output{{Status: result.StatusCompleted}})
			diagnosticTestFields(t, diagnosticTestSummary(t, log.String()), want)
			if strings.Count(log.String(), "\n") != 1 {
				t.Fatalf("endpoint introduced extra lines: %q", log.String())
			}
		})
	}
}

type diagnosticTestErrorWriter struct{ calls int }

func (w *diagnosticTestErrorWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, errors.New("diagnostic sink unavailable")
}

func TestDiagnosticsWriterErrorDoesNotAffectResult(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterAtomicCredential("ssh", stubAtomicAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) registrybridge.Attempt {
		return registrybridge.Attempt{Result: result.Attempt{
			Success: true, Username: cred.Username, Password: cred.Password, Evidence: "kept evidence",
		}}
	}))
	opts := CredentialProbeOptions{
		Concurrency: 1, PerTargetConcurrency: 1, StopOnSuccess: true, Credentials: diagnosticTestCredentials(),
	}
	want := RunWithRegistry(context.Background(), reg, []SecurityCandidate{diagnosticTestCandidate()}, opts)
	writer := &diagnosticTestErrorWriter{}
	opts.DiagnosticWriter = writer
	got := RunWithRegistry(context.Background(), reg, []SecurityCandidate{diagnosticTestCandidate()}, opts)
	if writer.calls == 0 || !reflect.DeepEqual(got, want) || !got.Results[0].Success {
		t.Fatalf("writer calls=%d, got=%+v want=%+v", writer.calls, got, want)
	}
	// The optional sink is not part of the public JSON options contract.
	encoded, err := json.Marshal(opts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "DiagnosticWriter") || strings.Contains(string(encoded), "diagnostic_writer") {
		t.Fatalf("writer leaked into options JSON: %s", encoded)
	}
}
