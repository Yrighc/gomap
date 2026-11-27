package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/assetprobe"
	"github.com/yrighc/gomap/pkg/secprobe"
	"github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type cliCredentialFunc func(context.Context, strategy.Target, strategy.Credential) registry.Attempt

func (f cliCredentialFunc) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registry.Attempt {
	return f(ctx, target, cred)
}

type cliScanFunc func(context.Context, []string, assetprobe.ScanCommonOptions) (*assetprobe.BatchScanResult, error)

func (f cliScanFunc) ScanTargets(ctx context.Context, targets []string, opts assetprobe.ScanCommonOptions) (*assetprobe.BatchScanResult, error) {
	return f(ctx, targets, opts)
}

func cliAssetBatch() *assetprobe.BatchScanResult {
	return &assetprobe.BatchScanResult{Results: []assetprobe.TargetScanResult{
		{Target: "first", Result: &assetprobe.ScanResult{Target: "first", ResolvedIP: "192.0.2.1", Protocol: assetprobe.ProtocolTCP, Ports: []assetprobe.PortResult{{Port: 22, Open: true, Service: "ssh", Version: "fixture", Banner: "banner,with comma", DNSNames: []string{"a", "b"}}}, Meta: assetprobe.ScanMeta{OpenPorts: 1, FingerprintedOpenPorts: 1}}},
		{Target: "later", Result: &assetprobe.ScanResult{Target: "later", ResolvedIP: "192.0.2.2", Protocol: assetprobe.ProtocolTCP, Ports: []assetprobe.PortResult{{Port: 22, Open: true, Service: "ssh"}}, Meta: assetprobe.ScanMeta{OpenPorts: 1}}},
	}}
}

func cliTempWD(t *testing.T) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(old); err != nil {
			t.Error(err)
		}
	})
}

func cliCSV(t *testing.T) [][]string {
	t.Helper()
	f, err := os.Open(filepath.Join("logs", "port.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("missing CSV header")
	}
	// scan_time is wall clock output, not an asset field.
	for _, row := range rows[1:] {
		row[0] = ""
	}
	return rows
}

func cliOutputAssets(t *testing.T, stdout string, weak bool) []*assetprobe.ScanResult {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	var assets []*assetprobe.ScanResult
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		var asset assetprobe.ScanResult
		if weak {
			var envelope portWithWeakOutput
			if err := json.Unmarshal(raw, &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Security == nil {
				t.Fatal("missing security output")
			}
			assets = append(assets, envelope.Asset)
		} else {
			if err := json.Unmarshal(raw, &asset); err != nil {
				t.Fatal(err)
			}
			assets = append(assets, &asset)
		}
	}
	return assets
}

func cliAssetLogs(stderr string) string {
	var lines []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, "发现开放端口 ") || strings.Contains(line, "发现服务命中 ") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// These gates compare only protected asset behavior, not the security envelope.
func TestRunPortWeakAssetIsolation(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		args                             []string
		udp, pn, nf, jsonl, csv, verbose bool
	}{
		{name: "tcp"},
		{name: "udp", args: []string{"-proto", "udp"}, udp: true},
		{name: "Pn", args: []string{"-Pn"}, pn: true},
		{name: "nf", args: []string{"-nf"}, nf: true},
		{name: "JSONL", args: []string{"-jl"}, jsonl: true},
		{name: "CSV", args: []string{"-csv", "-csv-mode", "overwrite"}, csv: true},
		{name: "verbose", args: []string{"-v"}, verbose: true},
		{name: "combined", args: []string{"-Pn", "-nf", "-jl", "-csv", "-csv-mode", "overwrite", "-v"}, pn: true, nf: true, jsonl: true, csv: true, verbose: true},
		{name: "udp_combined", args: []string{"-proto", "udp", "-Pn", "-nf", "-jl", "-csv", "-csv-mode", "overwrite", "-v"}, udp: true, pn: true, nf: true, jsonl: true, csv: true, verbose: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cliTempWD(t)
			batch := cliAssetBatch()
			protocol := assetprobe.ProtocolTCP
			if tc.udp {
				protocol = assetprobe.ProtocolUDP
				for _, item := range batch.Results {
					item.Result.Protocol = protocol
				}
			}
			raw, err := json.Marshal(batch)
			if err != nil {
				t.Fatal(err)
			}
			var original assetprobe.BatchScanResult
			if err := json.Unmarshal(raw, &original); err != nil {
				t.Fatal(err)
			}
			wantAssets := []*assetprobe.ScanResult{original.Results[0].Result, original.Results[1].Result}

			oldFactory, oldRunner, oldContext := newPortTargetScanner, runPortWeakProbe, newWeakSignalContext
			defer func() {
				newPortTargetScanner, runPortWeakProbe, newWeakSignalContext = oldFactory, oldRunner, oldContext
			}()
			var gotFactory assetprobe.Options
			var gotScan assetprobe.ScanCommonOptions
			var gotTargets []string
			factoryCalls, scanCalls, securityCalls, contextCalls := 0, 0, 0, 0
			var onEvent func(assetprobe.ScanEvent)
			scanner := cliScanFunc(func(ctx context.Context, targets []string, opts assetprobe.ScanCommonOptions) (*assetprobe.BatchScanResult, error) {
				scanCalls++
				if ctx != context.Background() {
					t.Error("asset scan context changed")
				}
				if contextCalls != 0 {
					t.Error("security context initialized before asset scan")
				}
				gotScan, gotTargets = opts, append([]string(nil), targets...)
				onEvent(assetprobe.ScanEvent{Kind: assetprobe.ScanEventOpenPort, Target: "first", ResolvedIP: "192.0.2.1", Protocol: protocol, Port: 22})
				onEvent(assetprobe.ScanEvent{Kind: assetprobe.ScanEventServiceMatch, Target: "first", ResolvedIP: "192.0.2.1", Protocol: protocol, Port: 22, Service: "ssh", Version: "fixture"})
				return batch, nil
			})
			newPortTargetScanner = func(opts assetprobe.Options) (portTargetScanner, error) {
				factoryCalls++
				onEvent = opts.OnEvent
				if onEvent == nil {
					t.Fatal("missing asset event callback")
				}
				gotFactory = opts
				gotFactory.OnEvent = nil // callbacks are compared via their emitted asset logs
				return scanner, nil
			}
			newWeakSignalContext = func() (context.Context, context.CancelFunc) {
				contextCalls++
				return context.WithCancel(context.Background())
			}
			var authCalls atomic.Int32
			reg := secprobe.NewRegistry()
			reg.RegisterAtomicCredential("ssh", cliCredentialFunc(func(context.Context, strategy.Target, strategy.Credential) registry.Attempt {
				authCalls.Add(1)
				attempt := registry.Attempt{}
				attempt.Result.Success = true
				return attempt
			}))
			var weakOptions []secprobe.CredentialProbeOptions
			runPortWeakProbe = func(ctx context.Context, asset *assetprobe.ScanResult, opts secprobe.CredentialProbeOptions) *secprobe.RunResult {
				securityCalls++
				weakOptions = append(weakOptions, opts)
				if !reflect.DeepEqual(batch, &original) {
					t.Error("asset changed before security call")
				}
				opts.Credentials = []secprobe.Credential{{Username: "fixture", Password: "fixture"}}
				result := secprobe.RunWithRegistry(ctx, reg, secprobe.BuildCandidates(asset, opts), opts)
				if !reflect.DeepEqual(batch, &original) {
					t.Error("asset changed by BuildCandidates/Run")
				}
				return &result
			}
			wantFactory := assetprobe.Options{PortConcurrency: 17, PortRateLimit: 19, Timeout: 3 * time.Second, ConsoleLog: tc.verbose, HostDiscovery: assetprobe.HostDiscoveryOptions{Disabled: tc.pn}}
			wantScan := assetprobe.ScanCommonOptions{PortSpec: "22", Protocol: protocol, PortConcurrency: 17, PortRateLimit: 19, Timeout: 3 * time.Second, MaxFingerprintPorts: 7, DisableServiceFingerprint: tc.nf, HoneypotOpenThreshold: 9, HoneypotOpenRatio: 0.6, HostDiscovery: assetprobe.HostDiscoveryOptions{Disabled: tc.pn}}
			args := append([]string{"-ips", "first,later", "-ports", "22", "-c", "17", "-rate", "19", "-timeout", "3", "-max-fp", "7", "-honeypot-open-threshold", "9", "-honeypot-open-ratio", "0.6"}, tc.args...)
			type weakVariant struct {
				name  string
				flags []string
				weak  bool
			}
			variants := []weakVariant{
				{name: "without_weak"},
				{name: "weak_parameters_without_enable", flags: []string{"-weak-concurrency", "-7", "-weak-per-target", "-3", "-weak-protocols", "redis", "-weak-stop-on-success=false", "-weak-enable-unauth", "-weak-enable-enrichment"}},
			}
			if !tc.udp {
				variants = append(variants,
					weakVariant{"weak_default", []string{"-weak"}, true},
					weakVariant{"weak_overrides", []string{"-weak", "-weak-protocols", "ssh", "-weak-concurrency", "3", "-weak-per-target", "2", "-weak-stop-on-success=false", "-weak-enable-unauth", "-weak-enable-enrichment"}, true},
				)
			}
			var baselineAssets []*assetprobe.ScanResult
			var baselineCSV [][]string
			var baselineLogs string
			var baselineFactory assetprobe.Options
			var baselineScan assetprobe.ScanCommonOptions
			for i, variant := range variants {
				factoryCalls, scanCalls, securityCalls, contextCalls = 0, 0, 0, 0
				authCalls.Store(0)
				weakOptions = nil
				stdout, stderr, code := capturePortRun(t, func() { runPort(append(append([]string(nil), args...), variant.flags...)) })
				if code != 0 {
					t.Fatalf("%s: exit=%d stderr=%s", variant.name, code, stderr)
				}
				if factoryCalls != 1 || scanCalls != 1 || !reflect.DeepEqual(gotTargets, []string{"first", "later"}) {
					t.Fatalf("%s: scanner calls/targets changed: %d/%d %v", variant.name, factoryCalls, scanCalls, gotTargets)
				}
				if !reflect.DeepEqual(gotFactory, wantFactory) || !reflect.DeepEqual(gotScan, wantScan) {
					t.Fatalf("%s: asset options changed: factory=%+v scan=%+v", variant.name, gotFactory, gotScan)
				}
				if variant.weak {
					if securityCalls != 2 || contextCalls != 1 || authCalls.Load() != 2 {
						t.Fatalf("%s: unexpected security calls=%d contexts=%d auth=%d", variant.name, securityCalls, contextCalls, authCalls.Load())
					}
					for _, opts := range weakOptions {
						if opts.Timeout != 3*time.Second {
							t.Errorf("%s: weak timeout=%v", variant.name, opts.Timeout)
						}
						if variant.name == "weak_overrides" {
							if opts.Concurrency != 3 || opts.PerTargetConcurrency != 2 || opts.StopOnSuccess || !opts.EnableUnauthorized || !opts.EnableEnrichment || !reflect.DeepEqual(opts.Protocols, []string{"ssh"}) {
								t.Errorf("weak override not independent: %+v", opts)
							}
						} else if opts.Concurrency != 10 || opts.PerTargetConcurrency != 0 || !opts.StopOnSuccess || opts.EnableUnauthorized || opts.EnableEnrichment {
							t.Errorf("weak defaults changed: %+v", opts)
						}
					}
				} else if securityCalls != 0 || contextCalls != 0 || authCalls.Load() != 0 {
					t.Fatalf("%s: nonweak command entered security phase", variant.name)
				}
				assets := cliOutputAssets(t, stdout, variant.weak)
				if !reflect.DeepEqual(assets, wantAssets) || !reflect.DeepEqual(batch, &original) {
					t.Fatalf("%s: assets mutated or output changed", variant.name)
				}
				if tc.jsonl && strings.Count(stdout, "\n") != 2 {
					t.Errorf("%s: expected two JSONL records, got %q", variant.name, stdout)
				}
				if tc.verbose {
					if !strings.Contains(stderr, "发现开放端口 target=first") || !strings.Contains(stderr, "发现服务命中 target=first") {
						t.Errorf("%s: missing verbose asset events: %s", variant.name, stderr)
					}
				} else if cliAssetLogs(stderr) != "" || (!variant.weak && stderr != "") {
					t.Errorf("%s: unexpected asset logs: %s", variant.name, stderr)
				}
				var rows [][]string
				if tc.csv {
					rows = cliCSV(t)
					if len(rows) != 3 || rows[0][1] != "target" || rows[1][1] != "first" || rows[2][1] != "later" || rows[1][8] != "banner,with comma" || rows[1][10] != "a;b" {
						t.Fatalf("%s: invalid asset CSV: %v", variant.name, rows)
					}
				}
				if i == 0 {
					baselineAssets, baselineCSV, baselineLogs, baselineFactory, baselineScan = assets, rows, cliAssetLogs(stderr), gotFactory, gotScan
				} else if !reflect.DeepEqual(assets, baselineAssets) || !reflect.DeepEqual(rows, baselineCSV) || cliAssetLogs(stderr) != baselineLogs || !reflect.DeepEqual(gotFactory, baselineFactory) || !reflect.DeepEqual(gotScan, baselineScan) {
					t.Fatalf("%s: weak settings changed protected asset behavior", variant.name)
				}
			}
		})
	}
}

func TestRunPortWeakCanceledEmptyResultsFlushCSVHeaderBeforeExit(t *testing.T) {
	cliTempWD(t)
	restore := stubPortScannerFactory(&stubPortScanner{batch: &assetprobe.BatchScanResult{}})
	defer restore()
	oldContext, oldRunner := newWeakSignalContext, runPortWeakProbe
	defer func() { newWeakSignalContext, runPortWeakProbe = oldContext, oldRunner }()
	newWeakSignalContext = func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx, cancel
	}
	runPortWeakProbe = func(context.Context, *assetprobe.ScanResult, secprobe.CredentialProbeOptions) *secprobe.RunResult {
		t.Error("no assets: security must not run")
		return nil
	}
	stdout, stderr, code := capturePortRun(t, func() {
		exitPort = func(code int) {
			data, err := os.ReadFile(filepath.Join("logs", "port.csv"))
			if err != nil || !strings.HasPrefix(string(data), "scan_time,target,") {
				t.Errorf("CSV header not flushed before exit: data=%q err=%v", data, err)
			}
			panic(portExitCode(code))
		}
		runPort([]string{"-target", "empty", "-weak", "-csv", "-csv-mode", "overwrite"})
	})
	if code != 1 || stdout != "" || !strings.Contains(stderr, "weak scan canceled") {
		t.Fatalf("expected cancellation without asset output: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunPortWeakCancellationPreservesLaterAssetsAndFlushesBeforeExit(t *testing.T) {
	cliTempWD(t)
	batch := cliAssetBatch()
	before, _ := json.Marshal(batch)
	scanned := false
	restore := stubPortScannerFactory(cliScanFunc(func(ctx context.Context, _ []string, _ assetprobe.ScanCommonOptions) (*assetprobe.BatchScanResult, error) {
		if ctx != context.Background() {
			t.Error("port asset context changed")
		}
		scanned = true
		return batch, nil
	}))
	defer restore()
	oldContext, oldRunner := newWeakSignalContext, runPortWeakProbe
	defer func() { newWeakSignalContext, runPortWeakProbe = oldContext, oldRunner }()
	var cancel context.CancelFunc
	contexts := 0
	newWeakSignalContext = func() (context.Context, context.CancelFunc) {
		if !scanned {
			t.Error("signal context created before asset scan completed")
		}
		contexts++
		ctx, stop := context.WithCancel(context.Background())
		cancel = stop
		return ctx, stop
	}
	var authCalls atomic.Int32
	reg := secprobe.NewRegistry()
	reg.RegisterAtomicCredential("ssh", cliCredentialFunc(func(ctx context.Context, _ strategy.Target, _ strategy.Credential) registry.Attempt {
		authCalls.Add(1)
		cancel()
		return registry.Attempt{}
	}))
	var securityResults []secprobe.RunResult
	runPortWeakProbe = func(ctx context.Context, asset *assetprobe.ScanResult, opts secprobe.CredentialProbeOptions) *secprobe.RunResult {
		opts.Credentials = []secprobe.Credential{{Username: "fixture", Password: "fixture"}}
		result := secprobe.RunWithRegistry(ctx, reg, secprobe.BuildCandidates(asset, opts), opts)
		securityResults = append(securityResults, result)
		return &result
	}
	exitObserved := false
	stdout, stderr, code := capturePortRun(t, func() {
		exitPort = func(code int) {
			exitObserved = true
			// Observe disk contents before os.Exit would bypass deferred Flush/Close.
			if rows := cliCSV(t); len(rows) != 3 || rows[2][1] != "later" {
				t.Errorf("CSV incomplete at exit: %v", rows)
			}
			panic(portExitCode(code))
		}
		runPort([]string{"-ips", "first,later", "-ports", "22", "-weak", "-csv", "-csv-mode", "overwrite", "-jl"})
	})
	if contexts != 1 || authCalls.Load() != 1 {
		t.Errorf("cancellation must persist across targets: contexts=%d authCalls=%d", contexts, authCalls.Load())
	}
	if code != 1 || !exitObserved {
		t.Errorf("expected nonzero exit after output: code=%d stderr=%q", code, stderr)
	}
	assets := cliOutputAssets(t, stdout, true)
	if len(assets) != 2 || !reflect.DeepEqual(assets[0], batch.Results[0].Result) || !reflect.DeepEqual(assets[1], batch.Results[1].Result) {
		t.Errorf("lost/changed assets: %s", stdout)
	}
	after, _ := json.Marshal(batch)
	if string(before) != string(after) {
		t.Error("security modified asset input")
	}
	if len(securityResults) != 2 || len(securityResults[1].Results) != 1 || securityResults[1].Results[0].Status != secprobe.StatusCanceled || securityResults[1].Meta.Attempted != 0 {
		t.Errorf("later target must be canceled without authentication: %+v", securityResults)
	}
}
