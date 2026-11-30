package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/yrighc/gomap/pkg/assetprobe"
	"github.com/yrighc/gomap/pkg/secprobe"
	"github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

func TestWeakDiagnosticsOnlyVerboseStderr(t *testing.T) {
	for _, command := range []string{"weak", "port"} {
		for _, verbose := range []bool{false, true} {
			name := command + "/quiet"
			if verbose {
				name = command + "/verbose"
			}
			t.Run(name, func(t *testing.T) {
				asset := &assetprobe.ScanResult{
					Target: "fixture", ResolvedIP: "127.0.0.1", Protocol: assetprobe.ProtocolTCP,
					Ports: []assetprobe.PortResult{{Port: 22, Open: true, Service: "ssh"}},
				}
				batch := &assetprobe.BatchScanResult{Results: []assetprobe.TargetScanResult{{Target: "fixture", Result: asset}}}
				restoreWeakScanner := stubWeakScannerFactory(&stubWeakScanner{batch: batch})
				defer restoreWeakScanner()
				restorePortScanner := stubPortScannerFactory(&stubPortScanner{batch: batch})
				defer restorePortScanner()
				oldWeak, oldPort := runWeakProbe, runPortWeakProbe
				defer func() { runWeakProbe, runPortWeakProbe = oldWeak, oldPort }()

				reg := secprobe.NewRegistry()
				reg.RegisterAtomicCredential("ssh", cliCredentialFunc(func(_ context.Context, _ strategy.Target, cred strategy.Credential) registry.Attempt {
					return registry.Attempt{Result: result.Attempt{
						Success: true, Username: cred.Username, Password: cred.Password,
						Evidence: "secret-provider-evidence", Error: "secret-provider-error",
					}}
				}))
				run := func(ctx context.Context, candidates []secprobe.SecurityCandidate, opts secprobe.CredentialProbeOptions) secprobe.RunResult {
					if verbose && opts.DiagnosticWriter != os.Stderr || !verbose && opts.DiagnosticWriter != nil {
						t.Error("diagnostic writer must only be stderr when verbose")
					}
					opts.Credentials = []secprobe.Credential{{Username: "secret-credential-user", Password: "secret-credential-password"}}
					return secprobe.RunWithRegistry(ctx, reg, candidates, opts)
				}
				runWeakProbe = run
				runPortWeakProbe = func(ctx context.Context, a *assetprobe.ScanResult, opts secprobe.CredentialProbeOptions) *secprobe.RunResult {
					r := run(ctx, secprobe.BuildCandidates(a, opts), opts)
					return &r
				}
				args := []string{"-ips", "fixture", "-ports", "22", "-jl"}
				if verbose {
					args = append(args, "-v")
				}
				var stdout, stderr string
				if command == "weak" {
					stdout, stderr = captureWeakRun(t, func() { runWeak(args) })
				} else {
					var code int
					stdout, stderr, code = capturePortRun(t, func() { runPort(append(args, "-weak")) })
					if code != 0 {
						t.Fatalf("exit %d: %s", code, stderr)
					}
				}
				if !json.Valid([]byte(stdout)) || strings.Contains(stdout, "[secprobe]") {
					t.Fatalf("diagnostics polluted structured stdout: %s", stdout)
				}
				for _, secret := range []string{"secret-credential-user", "secret-credential-password", "secret-provider-evidence"} {
					if !strings.Contains(stdout, secret) {
						t.Error("existing structured finding was altered")
					}
				}
				if strings.Contains(stderr, "secret-") {
					t.Fatal("stderr disclosed a credential or provider field")
				}
				if !verbose {
					if stderr != "" {
						t.Fatalf("nonverbose execution acquired logs: %s", stderr)
					}
					return
				}
				for _, token := range []string{"event=credential_list", "event=auth_start", "event=auth_end", "class=success", "event=auth_summary", "status=matched", "finished=1 peak=1", "event=phase_start phase=security", "event=phase_end phase=security"} {
					if !strings.Contains(stderr, token) {
						t.Errorf("missing %q in stderr: %s", token, stderr)
					}
				}
				if command == "weak" && !strings.Contains(stderr, "event=phase_end phase=discovery") {
					t.Error("missing discovery timing")
				}
			})
		}
	}
}
