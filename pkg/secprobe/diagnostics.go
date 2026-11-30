package secprobe

import (
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/engine"
	"github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

// Diagnostics deliberately accept no credential, evidence or raw error text.
// A session owns its writer lock; nil leaves the ordinary execution path intact.
type authenticationDiagnostics struct {
	mu      sync.Mutex
	writer  io.Writer
	started time.Time
	jobs    []*authenticationStats
}

type authenticationStats struct {
	jobIndex int
	target   strategy.Target
	loaded   bool
	total    int
	started  int
	classes  map[string]int
	calls    []authenticationInterval
}

type authenticationInterval struct {
	start time.Time
	end   time.Time
}

type diagnosticAuthenticator struct {
	next  registry.CredentialAuthenticator
	log   *authenticationDiagnostics
	stats *authenticationStats
}

func newAuthenticationDiagnostics(w io.Writer) *authenticationDiagnostics {
	if w == nil {
		return nil
	}
	return &authenticationDiagnostics{writer: w, started: time.Now()}
}

func (d *authenticationDiagnostics) wrap(jobIndex int, target strategy.Target, next registry.CredentialAuthenticator) *diagnosticAuthenticator {
	stats := &authenticationStats{jobIndex: jobIndex, target: target, classes: make(map[string]int)}
	d.jobs = append(d.jobs, stats)
	return &diagnosticAuthenticator{next: next, log: d, stats: stats}
}

func (a *diagnosticAuthenticator) credentialsLoaded(count int, ok bool) {
	d := a.log
	d.mu.Lock()
	defer d.mu.Unlock()
	a.stats.loaded, a.stats.total = ok, count
	d.prefix("credential_list", a.stats)
	fmt.Fprintf(d.writer, " loaded=%t credentials=%d\n", ok, count)
}

func (a *diagnosticAuthenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registry.Attempt {
	d := a.log
	d.mu.Lock()
	a.stats.started++
	n := a.stats.started
	d.prefix("auth_start", a.stats)
	fmt.Fprintf(d.writer, " attempt=%d\n", n)
	d.mu.Unlock()

	// Measure just the existing provider call, not diagnostic writes or queueing.
	start := time.Now()
	attempt := a.next.AuthenticateOnce(ctx, target, cred)
	end := time.Now()
	class := diagnosticResultClass(attempt.Result)

	d.mu.Lock()
	defer d.mu.Unlock()
	a.stats.calls = append(a.stats.calls, authenticationInterval{start: start, end: end})
	a.stats.classes[class]++
	d.prefix("auth_end", a.stats)
	fmt.Fprintf(d.writer, " attempt=%d duration_ms=%.3f class=%s finished=%d\n", n, milliseconds(end.Sub(start)), class, len(a.stats.calls))
	return attempt
}

func (d *authenticationDiagnostics) prefix(event string, stats *authenticationStats) {
	// Quote caller-supplied endpoint labels to prevent newline/log injection.
	fmt.Fprintf(d.writer, "[secprobe] event=%s elapsed_ms=%.3f candidate=%d target=%q resolved_ip=%q port=%d service=%q",
		event, milliseconds(time.Since(d.started)), stats.jobIndex+1,
		stats.target.Host, stats.target.IP, stats.target.Port, stats.target.Protocol)
}

var diagnosticClasses = []string{
	"success", "authentication", "connection", "timeout", "canceled",
	"insufficient_confirmation", "credentials", "configuration", "unspecified", "other",
}

func diagnosticResultClass(attempt result.Attempt) string {
	if attempt.Success {
		return "success"
	}
	// Never print an arbitrary provider-supplied ErrorCode; it may contain secrets.
	switch attempt.ErrorCode {
	case result.ErrorCodeAuthentication, result.ErrorCodeConnection, result.ErrorCodeTimeout,
		result.ErrorCodeCanceled, result.ErrorCodeInsufficientConfirmation,
		result.ErrorCodeCredentials, result.ErrorCodeConfiguration:
		return string(attempt.ErrorCode)
	case "":
		return "unspecified"
	default:
		return "other"
	}
}

func (d *authenticationDiagnostics) report(outputs []engine.Output) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, stats := range d.jobs {
		var total, minimum, maximum time.Duration
		var first, last time.Time
		for i, call := range stats.calls {
			duration := call.end.Sub(call.start)
			total += duration
			if i == 0 || duration < minimum {
				minimum = duration
			}
			if duration > maximum {
				maximum = duration
			}
			if first.IsZero() || call.start.Before(first) {
				first = call.start
			}
			if call.end.After(last) {
				last = call.end
			}
		}
		var average, wall time.Duration
		if len(stats.calls) > 0 {
			average = total / time.Duration(len(stats.calls))
			wall = last.Sub(first)
		}
		d.prefix("auth_summary", stats)
		fmt.Fprintf(d.writer, " status=%s loaded=%t credentials=%d started=%d finished=%d peak=%d auth_wall_ms=%.3f auth_total_ms=%.3f avg_ms=%.3f min_ms=%.3f max_ms=%.3f",
			outputs[stats.jobIndex].Status, stats.loaded, stats.total, stats.started, len(stats.calls), authenticationPeak(stats.calls),
			milliseconds(wall), milliseconds(total), milliseconds(average), milliseconds(minimum), milliseconds(maximum))
		for _, class := range diagnosticClasses {
			fmt.Fprintf(d.writer, " count_%s=%d", class, stats.classes[class])
		}
		fmt.Fprintln(d.writer)
	}
}

// Count overlapping provider intervals, not queued tasks or callbacks waiting
// for the diagnostic writer. Equal-time endings precede beginnings.
func authenticationPeak(calls []authenticationInterval) int {
	type boundary struct {
		at    time.Time
		delta int
	}
	boundaries := make([]boundary, 0, 2*len(calls))
	for _, call := range calls {
		if call.end.After(call.start) {
			boundaries = append(boundaries, boundary{call.start, 1}, boundary{call.end, -1})
		}
	}
	sort.Slice(boundaries, func(i, j int) bool {
		if boundaries[i].at.Equal(boundaries[j].at) {
			return boundaries[i].delta < boundaries[j].delta
		}
		return boundaries[i].at.Before(boundaries[j].at)
	})
	active, peak := 0, 0
	for _, b := range boundaries {
		active += b.delta
		if active > peak {
			peak = active
		}
	}
	return peak
}

func milliseconds(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}
