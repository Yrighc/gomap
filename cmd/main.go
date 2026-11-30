package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yrighc/gomap/pkg/assetprobe"
	"github.com/yrighc/gomap/pkg/secprobe"
)

const csvTimeLayout = "2006-01-02 15:04:05"

type portWithWeakOutput struct {
	Asset    *assetprobe.ScanResult `json:"asset"`
	Security *secprobe.RunResult    `json:"security"`
}

type hostDiscoverer interface {
	DiscoverHosts(context.Context, []string, assetprobe.DiscoverHostsOptions) (*assetprobe.BatchHostDiscoveryResult, error)
}

type portTargetScanner interface {
	ScanTargets(context.Context, []string, assetprobe.ScanCommonOptions) (*assetprobe.BatchScanResult, error)
}

type weakTargetScanner interface {
	ScanTargets(context.Context, []string, assetprobe.ScanCommonOptions) (*assetprobe.BatchScanResult, error)
}

type verboseEventWriter struct {
	mu                        sync.Mutex
	w                         io.Writer
	suppressHostDiscoveryLogs bool
}

var newHostDiscoverer = func() hostDiscoverer {
	// Standalone discovery supports a zero-value Scanner and needs no scan assets.
	return &assetprobe.Scanner{}
}

var newPortTargetScanner = func(opts assetprobe.Options) (portTargetScanner, error) {
	return assetprobe.NewScanner(opts)
}

var newWeakTargetScanner = func(opts assetprobe.Options) (weakTargetScanner, error) {
	return assetprobe.NewScanner(opts)
}

var newWeakSignalContext = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

var runPortWeakProbe = func(ctx context.Context, res *assetprobe.ScanResult, opts secprobe.CredentialProbeOptions) *secprobe.RunResult {
	candidates := secprobe.BuildCandidates(res, opts)
	result := secprobe.Run(ctx, candidates, opts)
	return &result
}

var runWeakProbe = func(ctx context.Context, candidates []secprobe.SecurityCandidate, opts secprobe.CredentialProbeOptions) secprobe.RunResult {
	return secprobe.Run(ctx, candidates, opts)
}

var exitHost = os.Exit
var exitPort = os.Exit
var exitWeak = os.Exit
var exitWeb = os.Exit
var exitDir = os.Exit

func newVerboseEventWriter(w io.Writer, suppressHostDiscoveryLogs bool) *verboseEventWriter {
	if w == nil {
		return nil
	}
	return &verboseEventWriter{w: w, suppressHostDiscoveryLogs: suppressHostDiscoveryLogs}
}

func (v *verboseEventWriter) handleAssetEvent(evt assetprobe.ScanEvent) {
	if v == nil || v.w == nil {
		return
	}
	if v.suppressHostDiscoveryLogs {
		switch evt.Kind {
		case assetprobe.ScanEventHostDiscoveryMatched, assetprobe.ScanEventHostDiscoveryNotMatched:
			return
		}
	}
	line := formatAssetEventLog(evt)
	if line == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	fmt.Fprintln(v.w, line)
}

func formatAssetEventLog(evt assetprobe.ScanEvent) string {
	switch evt.Kind {
	case assetprobe.ScanEventHostDiscoveryMatched:
		return fmt.Sprintf(
			"发现主机存活 target=%s resolved_ip=%s method=%s",
			evt.Target,
			evt.ResolvedIP,
			evt.Method,
		)
	case assetprobe.ScanEventHostDiscoveryNotMatched:
		return fmt.Sprintf(
			"未发现主机存活信号 target=%s resolved_ip=%s，跳过端口扫描",
			evt.Target,
			evt.ResolvedIP,
		)
	case assetprobe.ScanEventHostDiscoverySummary:
		if evt.Summary == nil {
			return ""
		}
		return fmt.Sprintf(
			"主机存活校验完成：总数=%d，已确认存活=%d，未确认存活=%d",
			evt.Summary.Total,
			len(evt.Summary.Alive),
			len(evt.Summary.Skipped),
		)
	case assetprobe.ScanEventOpenPort:
		return fmt.Sprintf(
			"发现开放端口 target=%s resolved_ip=%s protocol=%s port=%d",
			evt.Target,
			evt.ResolvedIP,
			evt.Protocol,
			evt.Port,
		)
	case assetprobe.ScanEventServiceMatch:
		line := fmt.Sprintf(
			"发现服务命中 target=%s resolved_ip=%s protocol=%s port=%d service=%s",
			evt.Target,
			evt.ResolvedIP,
			evt.Protocol,
			evt.Port,
			evt.Service,
		)
		if evt.Version != "" {
			line += fmt.Sprintf(" version=%s", evt.Version)
		}
		return line
	default:
		return ""
	}
}

func main() {
	if len(os.Args) < 2 {
		printRootUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "host":
		runHost(os.Args[2:])
	case "port":
		runPort(os.Args[2:])
	case "web":
		runWeb(os.Args[2:])
	case "dir":
		runDir(os.Args[2:])
	case "weak":
		runWeak(os.Args[2:])
	case "help", "-h", "--help":
		printRootUsage()
	default:
		if strings.HasPrefix(os.Args[1], "-") {
			fmt.Fprintln(os.Stderr, "[兼容模式] 检测到旧参数格式，已按 port 模式执行。建议迁移为: gomap port ...")
			runPort(os.Args[1:])
			return
		}
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", os.Args[1])
		printRootUsage()
		os.Exit(1)
	}
}

func runHost(args []string) {
	if code := runHostCommand(args); code != 0 {
		exitHost(code)
	}
}

// runHostCommand only adapts CLI arguments and output; probe policy stays in DiscoverHosts.
func runHostCommand(args []string) int {
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	// Route explicit help to stdout, but keep parse errors and usage off result output.
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)
	fs.Usage = func() {
		w := fs.Output()
		fmt.Fprintln(w, "用法: gomap host [options]")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "说明:")
		fmt.Fprintln(w, "  仅执行主机存活探测，使用自动探测策略，不执行端口扫描或服务识别")
		fmt.Fprintln(w, "  默认每行输出一个已确认存活的 IP；无信号表示未确认，不代表离线")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "选项:")
		fs.PrintDefaults()
		fmt.Fprintln(w)
		fmt.Fprintln(w, "示例:")
		fmt.Fprintln(w, "  gomap host -target 192.168.1.10")
		fmt.Fprintln(w, "  gomap host -ips 192.168.1.0/24 -v")
		fmt.Fprintln(w, "  gomap host -ips 192.168.1.10,192.168.2.0/24 -c 32 -timeout 1 -jl")
	}

	target := fs.String("target", "", "[必选，可用 -ips 代替] 单个 IP 或 CIDR，不支持域名")
	ips := fs.String("ips", "", "[必选，可用 -target 代替] 多个 IP/CIDR，逗号分隔，不支持域名")
	timeout := fs.Int("timeout", 1, "[可选] 单次探针超时秒数，不是整个批次的超时")
	var concurrency int
	fs.IntVar(&concurrency, "concurrency", 32, "[可选] 主机探测并发数")
	fs.IntVar(&concurrency, "c", 32, "[可选] 主机探测并发数（-concurrency 简写）")
	maxTargets := fs.Int("max-targets", 65536, "[可选] 展开、去重后最大目标数，超限报错，不截断")
	verbose := fs.Bool("v", false, "[可选] 向 stderr 输出存活/未确认/失败数量汇总")
	jsonLines := fs.Bool("jl", false, "[可选] 每个目标输出一行 JSON，包含未确认及失败结果")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(os.Stdout, flagOutput.String())
			return 0
		}
		fmt.Fprint(os.Stderr, flagOutput.String())
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "host 不接受位置参数，请使用 -target 或 -ips 指定 IP/CIDR")
		return 1
	}
	targets := collectTargets(*target, *ips)
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, formatRequiredArgError("target", "gomap host -target 192.168.1.10 或 -ips 192.168.1.0/24"))
		return 1
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("timeout", *timeout, "-timeout 1"))
		return 1
	}
	if int64(*timeout) > (1<<63-1)/int64(time.Second) {
		fmt.Fprintln(os.Stderr, "timeout 参数无效: 超出支持的秒数范围")
		return 1
	}
	if concurrency <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("concurrency", concurrency, "-c 32"))
		return 1
	}
	if *maxTargets <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("max-targets", *maxTargets, "-max-targets 65536"))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	batch, err := newHostDiscoverer().DiscoverHosts(ctx, targets, assetprobe.DiscoverHostsOptions{
		Concurrency: concurrency,
		MaxTargets:  *maxTargets,
		HostDiscovery: assetprobe.HostDiscoveryOptions{
			Timeout: time.Duration(*timeout) * time.Second,
		},
	})
	code := 0
	if err != nil {
		fmt.Fprintf(os.Stderr, "主机存活探测失败: %v\n", err)
		code = 1
	}
	if batch == nil {
		if err == nil {
			fmt.Fprintln(os.Stderr, "主机存活探测未返回结果")
		}
		return 1
	}

	alive, unconfirmed, failed := 0, 0, 0
	for _, item := range batch.Results {
		switch {
		case item.Error != "":
			failed++
			code = 1
			fmt.Fprintf(os.Stderr, "主机存活探测失败 target=%s: %s\n", item.Target, item.Error)
		case item.Matched:
			alive++
		default:
			unconfirmed++
		}

		var line string
		if *jsonLines {
			raw, marshalErr := marshalCLIJSON(item, false)
			if marshalErr != nil {
				fmt.Fprintf(os.Stderr, "结果序列化失败: %v\n", marshalErr)
				return 1
			}
			line = string(raw)
		} else if item.Matched && item.Error == "" {
			line = item.ResolvedIP
		} else {
			continue
		}
		if _, writeErr := fmt.Fprintln(os.Stdout, line); writeErr != nil {
			fmt.Fprintf(os.Stderr, "结果输出失败: %v\n", writeErr)
			return 1
		}
	}
	if *verbose {
		fmt.Fprintf(os.Stderr, "主机存活探测完成：总数=%d，已确认存活=%d，未确认存活=%d，失败=%d\n", len(batch.Results), alive, unconfirmed, failed)
	}
	return code
}

func runWeak(args []string) {
	fs := flag.NewFlagSet("weak", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() {
		fmt.Println("用法: gomap weak [options]")
		fmt.Println()
		fmt.Println("说明:")
		fmt.Println("  -weak-concurrency 是所有目标服务共享的全局上限，不代表单目标并发")
		fmt.Println("  -weak-per-target=0 表示按协议策略，并非不限并发；SSH 默认 1（串行）")
		fmt.Println("  实际并发同时受全局和单目标服务上限约束；全局默认 10 不会让单个 SSH 目标并发 10")
		fmt.Println("  提高凭据并发可能触发服务端限流或账号锁定；-timeout 不是整个字典的总时限")
		fmt.Println()
		fmt.Println("选项:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("示例:")
		fmt.Println("  gomap weak -target example.com -ports 21,22,3306,5432,6379")
		fmt.Println("  gomap weak -ips 192.168.1.10,192.168.1.0/30,example.com -ports 21,22,3306")
		fmt.Println("  gomap weak -ips 192.168.1.10 -ports 22 -timeout 5 -weak-per-target 3")
	}

	target := fs.String("target", "", "[必选，和 -ips 二选一] 单个扫描目标 IP 或域名")
	ips := fs.String("ips", "", "[必选，和 -target 二选一] 多个目标用逗号分隔，支持 IP/域名/CIDR")
	ports := fs.String("ports", "21,22,23,3306,5432,6379", "[可选] 端口表达式，例如 21,22,3306")
	protocols := fs.String("protocols", "", "[可选] 仅探测指定协议，逗号分隔")
	timeout := fs.Int("timeout", 1, "[可选] 资产发现与 secprobe 单次操作超时秒数，不是整个字典的总时限")
	weakConcurrency := fs.Int("weak-concurrency", 10, "[可选] 弱口令全局并发上限（所有目标服务共享，不是单目标并发）")
	weakPerTarget := fs.Int("weak-per-target", 0, "[可选] 单目标服务（地址+端口+协议）凭据并发上限（0=按协议策略，SSH 默认 1；仍受 -weak-concurrency 限制）")
	inlineCreds := fs.String("up", "", "[可选] 内联凭证，格式 'admin : admin,root : root'")
	credFile := fs.String("upf", "", "[可选] 凭证文件，一行一个 'admin : admin'")
	stopOnSuccess := fs.Bool("stop-on-success", true, "[可选] 单目标命中后停止继续尝试")
	enableUnauthorized := fs.Bool("enable-unauth", false, "[可选] 启用未授权访问探测")
	enableEnrichment := fs.Bool("enable-enrichment", false, "[可选] 为命中结果追加补充信息")
	verbose := fs.Bool("v", false, "[可选] 输出日志与逐次认证诊断到 stderr（诊断不含凭据）")
	jsonLines := fs.Bool("jl", false, "[可选] 最终结果按单行 JSON 输出（JSONL）")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		exitWeak(2)
	}

	targets := collectTargets(*target, *ips)
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, formatRequiredArgError("target", "gomap weak -target example.com 或 -ips 1.1.1.1,example.com"))
		exitWeak(1)
	}
	if err := validatePortFlag(*ports); err != nil {
		fmt.Fprintln(os.Stderr, formatPortValidationError(err))
		exitWeak(1)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("timeout", *timeout, "-timeout 1"))
		exitWeak(1)
	}
	if *weakConcurrency <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("weak-concurrency", *weakConcurrency, "-weak-concurrency 10"))
		exitWeak(1)
	}
	if *weakPerTarget < 0 {
		fmt.Fprintln(os.Stderr, formatNonNegativeArgError("weak-per-target", *weakPerTarget, "-weak-per-target 3"))
		exitWeak(1)
	}

	creds, err := collectCredentials(*inlineCreds, *credFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitWeak(1)
	}

	ctx, stop := newWeakSignalContext()
	defer stop()

	discoveryTimeout := time.Duration(*timeout) * time.Second
	eventWriter := newVerboseEventWriter(os.Stderr, isBatchTargetInput(*target, *ips))
	scanner, err := newWeakTargetScanner(assetprobe.Options{
		Timeout:    discoveryTimeout,
		ConsoleLog: *verbose,
		OnEvent: func(evt assetprobe.ScanEvent) {
			if *verbose {
				eventWriter.handleAssetEvent(evt)
			}
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitWeak(1)
	}

	var discoveryStarted time.Time
	if *verbose {
		fmt.Fprintln(os.Stderr, "[secprobe] event=phase_start phase=discovery")
		discoveryStarted = time.Now()
	}
	batchRes, err := scanner.ScanTargets(ctx, targets, assetprobe.ScanCommonOptions{
		PortSpec: *ports,
		Protocol: assetprobe.ProtocolTCP,
		Timeout:  discoveryTimeout,
	})
	if *verbose {
		fmt.Fprintf(os.Stderr, "[secprobe] event=phase_end phase=discovery duration_ms=%.3f\n", float64(time.Since(discoveryStarted))/float64(time.Millisecond))
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "batch scan finished with error: %v\n", err)
		if batchRes == nil {
			exitWeak(1)
		}
	}
	if ctx.Err() != nil {
		fmt.Fprintf(os.Stderr, "weak scan canceled: %v\n", ctx.Err())
		exitWeak(1)
	}
	if batchRes == nil {
		fmt.Fprintln(os.Stderr, "batch scan finished with no results")
		exitWeak(1)
	}

	secprobeOpts := secprobe.CredentialProbeOptions{
		Protocols:            splitComma(*protocols),
		Concurrency:          *weakConcurrency,
		PerTargetConcurrency: *weakPerTarget,
		Timeout:              discoveryTimeout,
		StopOnSuccess:        *stopOnSuccess,
		Credentials:          creds,
		EnableUnauthorized:   *enableUnauthorized,
		EnableEnrichment:     *enableEnrichment,
	}
	if *verbose {
		secprobeOpts.DiagnosticWriter = os.Stderr
	}

	candidates := make([]secprobe.SecurityCandidate, 0)
	for _, item := range batchRes.Results {
		if item.Error != "" {
			fmt.Fprintf(os.Stderr, "scan %s failed: %s\n", item.Target, item.Error)
			continue
		}
		if item.Result == nil {
			fmt.Fprintf(os.Stderr, "scan %s failed: empty result\n", item.Target)
			continue
		}
		candidates = append(candidates, secprobe.BuildCandidates(item.Result, secprobeOpts)...)
	}

	var securityStarted time.Time
	if *verbose {
		fmt.Fprintln(os.Stderr, "[secprobe] event=phase_start phase=security")
		securityStarted = time.Now()
	}
	result := runWeakProbe(ctx, candidates, secprobeOpts)
	if *verbose {
		fmt.Fprintf(os.Stderr, "[secprobe] event=phase_end phase=security duration_ms=%.3f\n", float64(time.Since(securityStarted))/float64(time.Millisecond))
		printVerboseWeakFindings(os.Stderr, result.Results)
		printVerboseWeakSummary(os.Stderr, result.Meta)
	}
	output, err := result.ToJSON(!*jsonLines)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitWeak(1)
	}
	fmt.Println(string(output))
	if ctx.Err() != nil {
		exitWeak(1)
	}
}

func runPort(args []string) {
	fs := flag.NewFlagSet("port", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() {
		fmt.Println("用法: gomap port [options]")
		fmt.Println()
		fmt.Println("说明:")
		fmt.Println("  默认先执行 HostDiscovery，确认目标存在存活信号后再进入正式 TCP 端口扫描")
		fmt.Println("  使用 -Pn 可跳过 HostDiscovery，行为与 Nmap -Pn 一致，直接对目标执行端口扫描")
		fmt.Println("  若 HostDiscovery 未获取到任何存活信号，则该目标会被跳过，不再执行完整端口扫描")
		fmt.Println("  使用 -nf 跳过 TCP 服务识别，仅返回端口发现结果；可与 -Pn 组合")
		fmt.Println("  仅启用 -weak 时：-weak-concurrency 是所有目标服务共享的全局上限，不代表单目标并发")
		fmt.Println("  -weak-per-target=0 表示按协议策略，并非不限并发；SSH 默认 1（串行）")
		fmt.Println("  实际并发同时受全局和单目标服务上限约束；全局默认 10 不会让单个 SSH 目标并发 10")
		fmt.Println("  弱口令并发参数不改变端口扫描的 -c/-concurrency；提高凭据并发可能触发服务端限流或账号锁定")
		fmt.Println()
		fmt.Println("选项:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("示例:")
		fmt.Println("  gomap port -target example.com -ports 1-1024")
		fmt.Println("  gomap port -ips 192.168.1.10,192.168.1.0/30,example.com -ports 80,443")
		fmt.Println("  gomap port -target example.com -ports 1-65535 -Pn")
		fmt.Println("  gomap port -target example.com -ports 1-65535 -Pn -nf")
		fmt.Println("  gomap port -target example.com -ports 80,443,1-1024 -c 200 -rate 3000")
		fmt.Println("  gomap port -ips 192.168.1.10 -ports 22 -weak -timeout 5 -weak-per-target 3")
	}
	target := fs.String("target", "", "[必选，和 -ips 二选一] 单个扫描目标 IP 或域名")
	ips := fs.String("ips", "", "[必选，和 -target 二选一] 多个目标用逗号分隔，支持 IP/域名/CIDR")
	ports := fs.String("ports", "80,443", "[可选] 端口表达式，例如 80,443,1-1024")
	proto := fs.String("proto", "tcp", "[可选] 扫描协议: tcp|udp")
	portConcurrency := fs.Int("concurrency", 200, "[可选] 端口扫描并发数")
	portConcurrencyShort := fs.Int("c", 200, "[可选] 端口扫描并发数")
	portRateLimit := fs.Int("ratelimit", 0, "[可选] 端口扫描全局速率限制（每秒）")
	portRateLimitShort := fs.Int("rate", 0, "[可选] 端口扫描全局速率限制（每秒）")
	timeout := fs.Int("timeout", 2, "[可选] 超时秒数")
	disableHostDiscovery := fs.Bool("Pn", false, "[可选] 跳过 HostDiscovery，直接扫描端口（兼容 Nmap -Pn 语义）")
	disableServiceFingerprint := fs.Bool("nf", false, "[可选] 跳过 TCP 服务识别，仅扫描端口（no fingerprint）")
	maxFingerprintPorts := fs.Int("max-fp", 50, "[可选] 最多做服务识别的开放端口数")
	maxFingerprintPortsLong := fs.Int("max-fingerprint-ports", 50, "[可选] 最多做服务识别的开放端口数")
	honeypotOpenThreshold := fs.Int("honeypot-open-threshold", 100, "[可选] 疑似蜜罐判定最小开放端口数阈值")
	honeypotOpenRatio := fs.Float64("honeypot-open-ratio", 0.85, "[可选] 疑似蜜罐判定开放占比阈值，范围 0~1")
	enableCSV := fs.Bool("csv", false, "[可选] 将扫描结果写入 logs/port.csv")
	csvMode := fs.String("csv-mode", "append", "[可选] CSV 写入模式: append|overwrite")
	verbose := fs.Bool("v", false, "[可选] 控制台实时日志（保留 logs 文件）；配合 -weak 时追加不含凭据的认证诊断到 stderr")
	jsonLines := fs.Bool("jl", false, "[可选] 最终结果按单行 JSON 输出（JSONL）")
	enableWeak := fs.Bool("weak", false, "[可选] 在端口扫描后执行账号口令探测")
	weakProtocols := fs.String("weak-protocols", "", "[可选] 限定 weak 探测协议，逗号分隔")
	weakConcurrency := fs.Int("weak-concurrency", 10, "[可选，仅 -weak] 弱口令全局并发上限（所有目标服务共享，不是单目标并发）")
	weakPerTarget := fs.Int("weak-per-target", 0, "[可选，仅 -weak] 单目标服务（地址+端口+协议）凭据并发上限（0=按协议策略，SSH 默认 1；仍受 -weak-concurrency 限制）")
	weakStopOnSuccess := fs.Bool("weak-stop-on-success", true, "[可选] weak 命中后停止继续尝试")
	weakEnableUnauthorized := fs.Bool("weak-enable-unauth", false, "[可选] 启用 weak 未授权访问探测")
	weakEnableEnrichment := fs.Bool("weak-enable-enrichment", false, "[可选] 为 weak 命中结果追加补充信息")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		exitPort(2)
	}

	targets := collectTargets(*target, *ips)
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, formatRequiredArgError("target", "gomap port -target example.com 或 -ips 1.1.1.1,example.com"))
		exitPort(1)
	}
	if err := validatePortFlag(*ports); err != nil {
		fmt.Fprintln(os.Stderr, formatPortValidationError(err))
		exitPort(1)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("timeout", *timeout, "-timeout 2"))
		exitPort(1)
	}
	if *honeypotOpenThreshold <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("honeypot-open-threshold", *honeypotOpenThreshold, "-honeypot-open-threshold 100"))
		exitPort(1)
	}
	if *honeypotOpenRatio <= 0 || *honeypotOpenRatio > 1 {
		fmt.Fprintln(os.Stderr, formatRangeArgError("honeypot-open-ratio", fmt.Sprintf("%g", *honeypotOpenRatio), "(0,1]", "-honeypot-open-ratio 0.85"))
		exitPort(1)
	}
	finalPortConcurrency := *portConcurrency
	if *portConcurrencyShort != 200 {
		finalPortConcurrency = *portConcurrencyShort
	}
	if finalPortConcurrency <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("concurrency", finalPortConcurrency, "-concurrency 200"))
		exitPort(1)
	}
	finalPortRateLimit := *portRateLimit
	if *portRateLimitShort > 0 {
		finalPortRateLimit = *portRateLimitShort
	}
	if finalPortRateLimit < 0 {
		fmt.Fprintln(os.Stderr, formatNonNegativeArgError("ratelimit", finalPortRateLimit, "-ratelimit 3000"))
		exitPort(1)
	}
	if *enableWeak && *weakConcurrency <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("weak-concurrency", *weakConcurrency, "-weak-concurrency 10"))
		exitPort(1)
	}
	if *enableWeak && *weakPerTarget < 0 {
		fmt.Fprintln(os.Stderr, formatNonNegativeArgError("weak-per-target", *weakPerTarget, "-weak-per-target 3"))
		exitPort(1)
	}
	if err := validateEnumArg("proto", *proto, []string{"tcp", "udp"}, "-proto tcp"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitPort(1)
	}
	protocol, err := resolvePortProtocol(*proto, *enableWeak)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitPort(1)
	}
	hostDiscovery := assetprobe.HostDiscoveryOptions{Disabled: *disableHostDiscovery}
	eventWriter := newVerboseEventWriter(os.Stderr, isBatchTargetInput(*target, *ips))

	scanner, err := newPortTargetScanner(assetprobe.Options{
		PortConcurrency: finalPortConcurrency,
		PortRateLimit:   finalPortRateLimit,
		Timeout:         time.Duration(*timeout) * time.Second,
		ConsoleLog:      *verbose,
		HostDiscovery:   hostDiscovery,
		OnEvent: func(evt assetprobe.ScanEvent) {
			if *verbose {
				eventWriter.handleAssetEvent(evt)
			}
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitPort(1)
	}

	var csvWriter *csv.Writer
	var csvFile *os.File
	if *enableCSV {
		header := []string{
			"scan_time", "target", "resolved_ip", "protocol", "port", "open", "service", "version",
			"banner", "subject", "dns_names", "open_ports",
			"fingerprinted_open_ports", "skipped_fingerprint_ports", "suspected_honeypot", "honeypot_reason",
		}
		csvFile, csvWriter, err = openCSVWriter(filepath.Join("logs", "port.csv"), *csvMode, header)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			exitPort(1)
		}
		defer csvFile.Close()
		defer csvWriter.Flush()
	}

	finalMaxFingerprintPorts := *maxFingerprintPorts
	if *maxFingerprintPortsLong != 50 {
		finalMaxFingerprintPorts = *maxFingerprintPortsLong
	}

	batchRes, err := scanner.ScanTargets(context.Background(), targets, assetprobe.ScanCommonOptions{
		PortSpec:                  *ports,
		Protocol:                  protocol,
		PortConcurrency:           finalPortConcurrency,
		PortRateLimit:             finalPortRateLimit,
		Timeout:                   time.Duration(*timeout) * time.Second,
		MaxFingerprintPorts:       finalMaxFingerprintPorts,
		DisableServiceFingerprint: *disableServiceFingerprint,
		HoneypotOpenThreshold:     *honeypotOpenThreshold,
		HoneypotOpenRatio:         *honeypotOpenRatio,
		HostDiscovery:             hostDiscovery,
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "batch scan finished with error: %v\n", err)
		if batchRes == nil {
			exitPort(1)
		}
	}
	if batchRes == nil {
		fmt.Fprintln(os.Stderr, "batch scan finished with no results")
		exitPort(1)
	}

	// Security cancellation must survive target boundaries without changing the
	// asset scan's context or dropping already collected asset/CSV output.
	var weakCtx context.Context
	if *enableWeak {
		var stopWeak context.CancelFunc
		weakCtx, stopWeak = newWeakSignalContext()
		defer stopWeak()
	}

	for _, item := range batchRes.Results {
		if item.Error != "" {
			fmt.Fprintf(os.Stderr, "scan %s failed: %s\n", item.Target, item.Error)
			continue
		}
		res := item.Result
		if res == nil {
			fmt.Fprintf(os.Stderr, "scan %s failed: empty result\n", item.Target)
			continue
		}
		if len(res.Ports) == 0 {
			continue
		}
		var security *secprobe.RunResult
		if *enableWeak {
			weakOpts := buildPortWeakProbeOptions(
				*weakProtocols,
				*weakConcurrency,
				*weakPerTarget,
				time.Duration(*timeout)*time.Second,
				*weakStopOnSuccess,
				*weakEnableUnauthorized,
				*weakEnableEnrichment,
			)
			var securityStarted time.Time
			if *verbose {
				weakOpts.DiagnosticWriter = os.Stderr
				fmt.Fprintf(os.Stderr, "[secprobe] event=phase_start phase=security target=%q\n", res.Target)
				securityStarted = time.Now()
			}
			// An already canceled Run reports canceled candidates without network I/O.
			security = runPortWeakProbe(weakCtx, res, weakOpts)
			if *verbose {
				fmt.Fprintf(os.Stderr, "[secprobe] event=phase_end phase=security target=%q duration_ms=%.3f\n", res.Target, float64(time.Since(securityStarted))/float64(time.Millisecond))
			}
		}
		output, _ := marshalPortOutput(res, security, !*jsonLines)
		fmt.Println(string(output))

		if csvWriter != nil {
			now := time.Now().Format(csvTimeLayout)
			for _, p := range res.Ports {
				row := []string{
					now,
					res.Target,
					res.ResolvedIP,
					string(res.Protocol),
					strconv.Itoa(p.Port),
					strconv.FormatBool(p.Open),
					p.Service,
					p.Version,
					p.Banner,
					p.Subject,
					strings.Join(p.DNSNames, ";"),
					strconv.Itoa(res.Meta.OpenPorts),
					strconv.Itoa(res.Meta.FingerprintedOpenPorts),
					strconv.Itoa(res.Meta.SkippedFingerprintPorts),
					strconv.FormatBool(res.Meta.SuspectedHoneypot),
					res.Meta.HoneypotReason,
				}
				if err := csvWriter.Write(row); err != nil {
					fmt.Fprintf(os.Stderr, "写入 port.csv 失败: %v\n", err)
				}
			}
			csvWriter.Flush()
			if err := csvWriter.Error(); err != nil {
				fmt.Fprintf(os.Stderr, "刷新 port.csv 失败: %v\n", err)
			}
		}
	}
	// Every asset and CSV row has been emitted/flushed before os.Exit, which
	// does not run deferred functions.
	if weakCtx != nil && weakCtx.Err() != nil {
		fmt.Fprintf(os.Stderr, "weak scan canceled: %v\n", weakCtx.Err())
		exitPort(1)
	}
}

func runWeb(args []string) {
	fs := flag.NewFlagSet("web", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() {
		fmt.Println("用法: gomap web [options]")
		fmt.Println()
		fmt.Println("选项:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("示例:")
		fmt.Println("  gomap web -url https://example.com")
	}
	rawURL := fs.String("url", "", "[必选] 要识别的站点 URL，例如 https://example.com")
	timeout := fs.Int("timeout", 5, "[可选] 超时秒数")
	includeHeaders := fs.Bool("include-headers", false, "[可选] 返回响应头")
	maxBodyBytes := fs.Int("max-body", 0, "[可选] 返回体最大字节数，0 表示完整 body")
	enableCSV := fs.Bool("csv", false, "[可选] 将识别结果写入 logs/web.csv")
	csvMode := fs.String("csv-mode", "append", "[可选] CSV 写入模式: append|overwrite")
	verbose := fs.Bool("v", false, "[可选] 控制台实时打印日志（同时保留 logs 文件）")
	jsonLines := fs.Bool("jl", false, "[可选] 最终结果按单行 JSON 输出（JSONL）")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		exitWeb(2)
	}

	if strings.TrimSpace(*rawURL) == "" {
		fmt.Fprintln(os.Stderr, formatRequiredArgError("url", "gomap web -url https://example.com"))
		exitWeb(1)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("timeout", *timeout, "-timeout 5"))
		exitWeb(1)
	}
	if *maxBodyBytes < 0 {
		fmt.Fprintln(os.Stderr, formatNonNegativeArgError("max-body", *maxBodyBytes, "-max-body 0"))
		exitWeb(1)
	}

	scanner, err := assetprobe.NewScanner(assetprobe.Options{
		Timeout:    time.Duration(*timeout) * time.Second,
		ConsoleLog: *verbose,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitWeb(1)
	}

	page, err := scanner.DetectHomepageWithOptions(context.Background(), *rawURL, assetprobe.HomepageOptions{
		IncludeHeaders: *includeHeaders,
		MaxBodyBytes:   *maxBodyBytes,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitWeb(1)
	}

	output, _ := marshalCLIJSON(page, !*jsonLines)
	fmt.Println(string(output))

	if *enableCSV {
		header := []string{"scan_time", "url", "title", "status_code", "content_length", "server", "html_hash", "favicon_hash", "icp"}
		csvFile, csvWriter, err := openCSVWriter(filepath.Join("logs", "web.csv"), *csvMode, header)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			exitWeb(1)
		}
		defer csvFile.Close()

		row := []string{
			time.Now().Format(csvTimeLayout),
			page.URL,
			page.Title,
			strconv.Itoa(page.Response.Header.StatusCode),
			strconv.FormatInt(page.Response.Header.ContentLength, 10),
			page.Response.Header.Server,
			page.HTMLHash,
			page.FaviconHash,
			page.ICP,
		}
		if err := csvWriter.Write(row); err != nil {
			fmt.Fprintf(os.Stderr, "写入 web.csv 失败: %v\n", err)
		}
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			fmt.Fprintf(os.Stderr, "刷新 web.csv 失败: %v\n", err)
		}
	}
}

func runDir(args []string) {
	fs := flag.NewFlagSet("dir", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() {
		fmt.Println("用法: gomap dir [options]")
		fmt.Println()
		fmt.Println("选项:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("示例:")
		fmt.Println("  gomap dir -url https://example.com -dict normal -dict-max 500")
	}
	rawURL := fs.String("url", "", "[必选] 目录爆破目标 URL，例如 https://example.com")
	timeout := fs.Int("timeout", 3, "[可选] 超时秒数")
	dictLevel := fs.String("dict", "simple", "[可选] 目录爆破字典级别: simple|normal|diff")
	dictFile := fs.String("dict-file", "", "[可选] 自定义目录爆破字典文件路径")
	dictMax := fs.Int("dict-max", 0, "[可选] 目录爆破最多加载路径条数，0 表示不限制")
	dictConcurrency := fs.Int("dict-concurrency", 50, "[可选] 目录爆破并发数")
	enableCSV := fs.Bool("csv", false, "[可选] 将目录爆破结果写入 logs/dir.csv")
	csvMode := fs.String("csv-mode", "append", "[可选] CSV 写入模式: append|overwrite")
	verbose := fs.Bool("v", false, "[可选] 控制台实时打印日志（同时保留 logs 文件）")
	jsonLines := fs.Bool("jl", false, "[可选] 最终结果按单行 JSON 输出（JSONL）")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		exitDir(2)
	}
	if strings.TrimSpace(*rawURL) == "" {
		fmt.Fprintln(os.Stderr, formatRequiredArgError("url", "gomap dir -url https://example.com"))
		exitDir(1)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, formatPositiveArgError("timeout", *timeout, "-timeout 3"))
		exitDir(1)
	}
	if err := validateEnumArg("dict", *dictLevel, []string{"simple", "normal", "diff"}, "-dict normal"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitDir(1)
	}

	scanner, err := assetprobe.NewScanner(assetprobe.Options{
		Timeout:    time.Duration(*timeout) * time.Second,
		ConsoleLog: *verbose,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitDir(1)
	}

	res, err := scanner.ScanDirectories(context.Background(), *rawURL, assetprobe.DirBruteOptions{
		Enable:         true,
		Level:          assetprobe.DirBruteLevel(strings.ToLower(*dictLevel)),
		CustomDictFile: *dictFile,
		MaxPaths:       *dictMax,
		Concurrency:    *dictConcurrency,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitDir(1)
	}

	output, _ := marshalCLIJSON(res, !*jsonLines)
	fmt.Println(string(output))

	if *enableCSV {
		header := []string{
			"scan_time", "target", "resolved_ip", "port", "homepage_url", "homepage_title",
			"homepage_status_code", "path_url", "path_title", "path_status_code", "path_content_length", "path_html_hash",
		}
		csvFile, csvWriter, err := openCSVWriter(filepath.Join("logs", "dir.csv"), *csvMode, header)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			exitDir(1)
		}
		defer csvFile.Close()

		now := time.Now().Format(csvTimeLayout)
		if res.Homepage == nil {
			row := []string{
				now, res.Target, res.ResolvedIP, strconv.Itoa(res.Port),
				"", "", "", "", "", "", "", "",
			}
			if err := csvWriter.Write(row); err != nil {
				fmt.Fprintf(os.Stderr, "写入 dir.csv 失败: %v\n", err)
			}
		} else if len(res.Paths) == 0 {
			row := []string{
				now,
				res.Target,
				res.ResolvedIP,
				strconv.Itoa(res.Port),
				res.Homepage.URL,
				res.Homepage.Title,
				strconv.Itoa(res.Homepage.Response.Header.StatusCode),
				"", "", "", "", "",
			}
			if err := csvWriter.Write(row); err != nil {
				fmt.Fprintf(os.Stderr, "写入 dir.csv 失败: %v\n", err)
			}
		} else {
			for _, path := range res.Paths {
				row := []string{
					now,
					res.Target,
					res.ResolvedIP,
					strconv.Itoa(res.Port),
					res.Homepage.URL,
					res.Homepage.Title,
					strconv.Itoa(res.Homepage.Response.Header.StatusCode),
					path.URL,
					path.Title,
					strconv.Itoa(path.StatusCode),
					strconv.FormatInt(path.ContentLength, 10),
					path.HTMLHash,
				}
				if err := csvWriter.Write(row); err != nil {
					fmt.Fprintf(os.Stderr, "写入 dir.csv 失败: %v\n", err)
				}
			}
		}
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			fmt.Fprintf(os.Stderr, "刷新 dir.csv 失败: %v\n", err)
		}
	}
}

// openCSVWriter 按模式打开 CSV 文件；append 模式下仅在新文件时写表头。
func openCSVWriter(path, mode string, header []string) (*os.File, *csv.Writer, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "append"
	}
	if mode != "append" && mode != "overwrite" {
		return nil, nil, fmt.Errorf("csv-mode 参数无效: 仅支持 append|overwrite，当前值: %s。示例: -csv-mode append", mode)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, nil, fmt.Errorf("创建日志目录失败: %w", err)
	}

	fileFlags := os.O_CREATE | os.O_WRONLY
	writeHeader := false
	switch mode {
	case "overwrite":
		fileFlags |= os.O_TRUNC
		writeHeader = true
	default:
		fileFlags |= os.O_APPEND
		if fi, err := os.Stat(path); errors.Is(err, os.ErrNotExist) || (err == nil && fi.Size() == 0) {
			writeHeader = true
		} else if err != nil {
			return nil, nil, fmt.Errorf("检查 CSV 文件失败: %w", err)
		}
	}

	f, err := os.OpenFile(path, fileFlags, 0o644)
	if err != nil {
		return nil, nil, fmt.Errorf("打开 CSV 文件失败: %w", err)
	}
	w := csv.NewWriter(f)
	if writeHeader {
		if err := w.Write(header); err != nil {
			f.Close()
			return nil, nil, fmt.Errorf("写入 CSV 表头失败: %w", err)
		}
		w.Flush()
		if err := w.Error(); err != nil {
			f.Close()
			return nil, nil, fmt.Errorf("刷新 CSV 表头失败: %w", err)
		}
	}
	return f, w, nil
}

func parseURLTarget(raw string) (string, int, error) {
	if strings.TrimSpace(raw) == "" {
		return "", 0, errors.New("url 不能为空，例如: gomap dir -url https://example.com")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", 0, errors.New("无效 URL，请使用完整地址，例如: https://example.com")
	}
	host := u.Hostname()
	if host == "" {
		return "", 0, errors.New("URL 中缺少 host")
	}

	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, errors.New("URL 端口无效")
		}
		return host, port, nil
	}

	switch strings.ToLower(u.Scheme) {
	case "https":
		return host, 443, nil
	case "http":
		return host, 80, nil
	default:
		return "", 0, errors.New("URL scheme 必须是 http 或 https")
	}
}

func printVerboseWeakFindings(w io.Writer, results []secprobe.SecurityResult) {
	if w == nil {
		return
	}
	for _, item := range results {
		if !item.Success {
			continue
		}
		prefix := "发现弱口令命中"
		if item.FindingType == secprobe.FindingTypeUnauthorizedAccess || item.ProbeKind == secprobe.ProbeKindUnauthorized {
			prefix = "发现未授权访问命中"
		}
		line := fmt.Sprintf(
			"%s target=%s resolved_ip=%s service=%s port=%d",
			prefix,
			item.Target,
			item.ResolvedIP,
			item.Service,
			item.Port,
		)
		// Keep verbose diagnostics shareable. Credentials/evidence remain only
		// in the existing structured result, never in the stderr finding log.
		fmt.Fprintln(w, line)
	}
}

func printVerboseWeakSummary(w io.Writer, meta secprobe.SecurityMeta) {
	if w == nil {
		return
	}
	fmt.Fprintf(
		w,
		"弱口令探测完成：候选=%d 已尝试=%d 命中=%d 失败=%d 跳过=%d\n",
		meta.Candidates,
		meta.Attempted,
		meta.Succeeded,
		meta.Failed,
		meta.Skipped,
	)
}

func validatePortFlag(spec string) error {
	for _, segment := range strings.Split(spec, ",") {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		if strings.Contains(segment, "-") {
			parts := strings.Split(segment, "-")
			if len(parts) != 2 {
				return newPortValidationError("端口范围格式错误", segment)
			}
			if _, err := validatePortBoundary(parts[0], "start", segment); err != nil {
				return err
			}
			if _, err := validatePortBoundary(parts[1], "end", segment); err != nil {
				return err
			}
			continue
		}
		if _, err := validatePortBoundary(segment, "", segment); err != nil {
			return err
		}
	}
	return nil
}

func validatePortBoundary(raw, position, segment string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		switch position {
		case "start":
			return 0, newPortValidationError("起始端口格式错误", segment)
		case "end":
			return 0, newPortValidationError("结束端口格式错误", segment)
		default:
			return 0, newPortValidationError("端口格式错误", segment)
		}
	}
	if port < 1 || port > 65535 {
		if position == "" {
			return 0, newPortValidationError("端口超出范围", segment)
		}
		switch position {
		case "start":
			return 0, newPortValidationError("起始端口超出范围", segment)
		case "end":
			return 0, newPortValidationError("结束端口超出范围", segment)
		default:
			return 0, newPortValidationError("端口超出范围", segment)
		}
	}
	return port, nil
}

func formatPortValidationError(err error) string {
	var portErr *portValidationError
	if errors.As(err, &portErr) {
		return fmt.Sprintf("ports 参数无效: %s：%s。示例: 80,443,1-1024", portErr.Reason, portErr.Input)
	}
	return fmt.Sprintf("ports 参数无效: %v。示例: 80,443,1-1024", err)
}

func formatRequiredArgError(name, example string) string {
	return fmt.Sprintf("%s 参数缺失。示例: %s", name, example)
}

func formatPositiveArgError(name string, value int, example string) string {
	return fmt.Sprintf("%s 参数无效: 必须大于 0，当前值: %d。示例: %s", name, value, example)
}

func formatNonNegativeArgError(name string, value int, example string) string {
	return fmt.Sprintf("%s 参数无效: 不能小于 0，当前值: %d。示例: %s", name, value, example)
}

func formatRangeArgError(name, value, validRange, example string) string {
	return fmt.Sprintf("%s 参数无效: 必须在 %s 范围内，当前值: %s。示例: %s", name, validRange, value, example)
}

func validateEnumArg(name, value string, allowed []string, example string) error {
	normalized := strings.ToLower(strings.TrimSpace(value))
	for _, item := range allowed {
		if normalized == item {
			return nil
		}
	}
	return fmt.Errorf("%s 参数无效: 仅支持 %s，当前值: %s。示例: %s", name, strings.Join(allowed, "|"), value, example)
}

type portValidationError struct {
	Reason string
	Input  string
}

func (e *portValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Reason, e.Input)
}

func newPortValidationError(reason, input string) error {
	return &portValidationError{
		Reason: reason,
		Input:  input,
	}
}

func printRootUsage() {
	fmt.Println("GoMap 资产探测 CLI")
	fmt.Println()
	fmt.Println("用法:")
	fmt.Println("  gomap <command> [options]")
	fmt.Println()
	fmt.Println("命令:")
	fmt.Println("  host   主机存活探测（仅 IP/CIDR）")
	fmt.Println("  port   端口扫描与服务识别")
	fmt.Println("  web    首页识别")
	fmt.Println("  dir    目录爆破")
	fmt.Println("  weak   协议账号口令探测")
	fmt.Println()
	fmt.Println("示例:")
	fmt.Println("  gomap host -ips 192.168.1.0/24")
	fmt.Println("  gomap port -target example.com -ports 1-1024")
	fmt.Println("  gomap port -target example.com -ports 1-65535 -Pn")
	fmt.Println("  gomap web -url https://example.com")
	fmt.Println("  gomap dir -url https://example.com -dict normal -dict-max 500")
	fmt.Println("  gomap weak -target example.com -ports 21,22,3306,5432,6379")
}

func collectTargets(target, ips string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 8)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	add(target)
	for _, item := range strings.Split(ips, ",") {
		add(item)
	}
	return out
}

func isBatchTargetInput(target, ips string) bool {
	if strings.TrimSpace(ips) != "" {
		return true
	}
	target = strings.TrimSpace(target)
	return strings.Contains(target, "/")
}

func collectCredentials(inline, file string) ([]secprobe.Credential, error) {
	hasInline := strings.TrimSpace(inline) != ""
	hasFile := strings.TrimSpace(file) != ""
	lines := make([]string, 0)
	if hasInline {
		lines = append(lines, splitComma(inline)...)
	}
	if hasFile {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		lines = append(lines, strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")...)
	}

	out := make([]secprobe.Credential, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		username, password, ok := parseCredentialPair(line)
		if !ok {
			return nil, fmt.Errorf("invalid credential pair %q, expected 'username : password'", line)
		}
		out = append(out, secprobe.Credential{
			Username: username,
			Password: password,
		})
	}
	if (hasInline || hasFile) && len(out) == 0 {
		return nil, errors.New("no valid explicit credentials found")
	}
	return out, nil
}

func parseCredentialPair(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false
	}
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	username := strings.TrimSpace(parts[0])
	password := strings.TrimSpace(parts[1])
	if username == "" || password == "" {
		return "", "", false
	}
	return username, password, true
}

func splitComma(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func buildPortWeakProbeOptions(protocols string, concurrency int, perTargetConcurrency int, timeout time.Duration, stopOnSuccess bool, enableUnauthorized bool, enableEnrichment bool) secprobe.CredentialProbeOptions {
	return secprobe.CredentialProbeOptions{
		Protocols:            splitComma(protocols),
		Concurrency:          concurrency,
		PerTargetConcurrency: perTargetConcurrency,
		Timeout:              timeout,
		StopOnSuccess:        stopOnSuccess,
		EnableUnauthorized:   enableUnauthorized,
		EnableEnrichment:     enableEnrichment,
	}
}

func resolvePortProtocol(proto string, enableWeak bool) (assetprobe.Protocol, error) {
	protocol := assetprobe.ProtocolTCP
	if strings.EqualFold(proto, "udp") {
		protocol = assetprobe.ProtocolUDP
	}
	if enableWeak && protocol != assetprobe.ProtocolTCP {
		return "", errors.New("weak 仅支持 tcp 扫描，请移除 -weak 或使用 -proto tcp")
	}
	return protocol, nil
}

func marshalPortOutput(asset *assetprobe.ScanResult, security *secprobe.RunResult, pretty bool) ([]byte, error) {
	if security == nil {
		if asset == nil {
			return marshalCLIJSON(nil, pretty)
		}
		return asset.ToJSON(pretty)
	}
	return marshalCLIJSON(portWithWeakOutput{
		Asset:    asset,
		Security: security,
	}, pretty)
}

func marshalCLIJSON(v any, pretty bool) ([]byte, error) {
	if v == nil {
		return []byte("null"), nil
	}
	if pretty {
		return json.MarshalIndent(v, "", "  ")
	}
	return json.Marshal(v)
}
