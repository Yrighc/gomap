package assetprobe

import "time"

type Protocol string

type ScanEventKind string

const (
	ScanEventHostDiscoveryMatched    ScanEventKind = "host_discovery_matched"
	ScanEventHostDiscoveryNotMatched ScanEventKind = "host_discovery_not_matched"
	ScanEventHostDiscoverySummary    ScanEventKind = "host_discovery_summary"
	ScanEventOpenPort                ScanEventKind = "open_port"
	ScanEventServiceMatch            ScanEventKind = "service_match"
)

type ScanEvent struct {
	Kind       ScanEventKind
	Target     string
	ResolvedIP string
	Protocol   Protocol
	Port       int
	Service    string
	Version    string
	Method     string
	Summary    *HostDiscoverySummary
}

type HostDiscoverySummary struct {
	Total   int
	Alive   []HostDiscoveryTarget
	Skipped []HostDiscoveryTarget
}

type HostDiscoveryTarget struct {
	Target     string
	ResolvedIP string
	Method     string
}

const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

type HostDiscoveryMode string

const (
	HostDiscoveryICMPEcho   HostDiscoveryMode = "icmp-echo"
	HostDiscoveryTCPSYN     HostDiscoveryMode = "tcp-syn"
	HostDiscoveryTCPACK     HostDiscoveryMode = "tcp-ack"
	HostDiscoveryARP        HostDiscoveryMode = "arp"
	HostDiscoveryTCPConnect HostDiscoveryMode = "tcp-connect"
)

type HostDiscoveryOptions struct {
	// Disabled controls whether host discovery is skipped before TCP port scanning.
	Disabled bool
	// Modes defines ordered explicit probes. In effective configuration an empty
	// slice selects GoMap's target-aware automatic policy. For request overrides,
	// nil inherits the Scanner configuration while a non-nil empty slice selects automatic.
	Modes []HostDiscoveryMode
	// Timeout limits one ICMP/ARP round or one TCP port attempt.
	Timeout time.Duration
	// Retries is the maximum total attempt rounds, not the number of additional retries.
	// Explicit modes retry only their own normal no-signal rounds; automatic mode retries a normal policy round. Values <= 0 normalize to one round.
	Retries int
	// Ports defines TCP-family discovery ports. One TCP round attempts every valid configured port with at most eight concurrent connections.
	Ports []int
}

type Options struct {
	// PortConcurrency 控制端口扫描阶段的并发 worker 数量。
	PortConcurrency int
	// PortRateLimit 控制端口扫描的全局速率限制，单位为每秒发起的探测次数。
	PortRateLimit int
	// Timeout 是单次网络探测的基础超时时间。
	Timeout time.Duration
	// DisableWeakPassword 控制是否关闭弱口令探测逻辑。
	DisableWeakPassword bool
	// MaxFingerprintPorts 限制最多对多少个开放端口做深度服务指纹识别。
	MaxFingerprintPorts int
	// HoneypotOpenThreshold 是疑似蜜罐判定所需的最小开放端口数量阈值。
	HoneypotOpenThreshold int
	// HoneypotOpenRatio 是疑似蜜罐判定所需的开放端口占比阈值，范围通常为 0~1。
	HoneypotOpenRatio float64
	// ConsoleLog 控制日志是否同时输出到控制台。
	ConsoleLog bool
	// OnEvent 在扫描过程中同步接收开放端口/服务命中等事件。
	// 回调应及时返回；扫描取消不会抢占调用方的回调代码。
	OnEvent func(ScanEvent)
	// ProbesFile 是自定义服务探针文件路径，留空时使用仓库内默认探针。
	ProbesFile string
	// ServicesFile 是自定义服务映射文件路径，留空时使用仓库内默认映射。
	ServicesFile string
	// DisableLogging 控制是否完全关闭日志输出。
	DisableLogging bool
	// HostDiscovery 控制端口扫描前的主机存活验证行为。
	HostDiscovery HostDiscoveryOptions
}

type ScanRequest struct {
	// Target 是扫描目标，可以是 IP 或域名。
	Target string
	// Ports 是显式传入的端口列表。
	Ports []int
	// PortSpec 是形如 "80,443,1-1024" 的端口表达式。
	PortSpec string
	// Protocol 指定本次扫描使用 tcp 还是 udp。
	Protocol Protocol
	// PortConcurrency 用于覆盖 Scanner 默认端口扫描并发配置。
	PortConcurrency int
	// PortRateLimit 用于覆盖 Scanner 默认端口扫描全局速率限制。
	PortRateLimit int
	// Timeout 用于覆盖 Scanner 默认超时配置。
	Timeout time.Duration
	// MaxFingerprintPorts 用于覆盖最多参与服务识别的开放端口数量。
	MaxFingerprintPorts int
	// DisableServiceFingerprint 控制是否跳过 TCP 服务指纹阶段，仅返回端口发现结果。
	DisableServiceFingerprint bool
	// HoneypotOpenThreshold 用于覆盖疑似蜜罐判定的开放端口数量阈值。
	HoneypotOpenThreshold int
	// HoneypotOpenRatio 用于覆盖疑似蜜罐判定的开放占比阈值。
	HoneypotOpenRatio float64
	// HostDiscovery 用于覆盖 Scanner 默认主机存活验证配置。
	HostDiscovery HostDiscoveryOptions
}

// ScanCommonOptions 定义批量目标扫描时共享的一组扫描参数。
// 它与 ScanRequest 的区别在于不包含 Target，由 ScanTargets 单独接收目标列表。
type ScanCommonOptions struct {
	// Ports 是显式传入的端口列表。
	Ports []int
	// PortSpec 是形如 "80,443,1-1024" 的端口表达式。
	PortSpec string
	// Protocol 指定本次扫描使用 tcp 还是 udp。
	Protocol Protocol
	// PortConcurrency 用于覆盖 Scanner 默认端口扫描并发配置。
	PortConcurrency int
	// PortRateLimit 用于覆盖 Scanner 默认端口扫描全局速率限制。
	PortRateLimit int
	// Timeout 用于覆盖 Scanner 默认超时配置。
	Timeout time.Duration
	// MaxFingerprintPorts 用于覆盖最多参与服务识别的开放端口数量。
	MaxFingerprintPorts int
	// DisableServiceFingerprint 控制是否跳过 TCP 服务指纹阶段，仅返回端口发现结果。
	DisableServiceFingerprint bool
	// HoneypotOpenThreshold 用于覆盖疑似蜜罐判定的开放端口数量阈值。
	HoneypotOpenThreshold int
	// HoneypotOpenRatio 用于覆盖疑似蜜罐判定的开放占比阈值。
	HoneypotOpenRatio float64
	// HostDiscovery 用于覆盖 Scanner 默认主机存活验证配置。
	HostDiscovery HostDiscoveryOptions
}

type ScanResult struct {
	// Target 是请求中的原始目标。
	Target string
	// ResolvedIP 是最终用于连接的解析后 IP。
	ResolvedIP string
	// Protocol 是本次扫描实际使用的协议。
	Protocol Protocol
	// Meta 是本次扫描的统计与诊断信息。
	Meta ScanMeta
	// Ports 是最终返回的开放端口结果列表。
	Ports []PortResult
}

// BatchScanResult 表示一次多目标扫描的聚合结果。
type BatchScanResult struct {
	// Results 按输入目标顺序返回每个目标的扫描结果或错误。
	Results []TargetScanResult
}

// DiscoverHostsOptions controls one standalone host-discovery batch.
type DiscoverHostsOptions struct {
	// HostDiscovery overrides the Scanner host-discovery configuration. Disabled
	// is ignored because calling DiscoverHosts explicitly requests discovery.
	HostDiscovery HostDiscoveryOptions
	// Concurrency limits concurrently discovered targets. Values <= 0 use 32.
	Concurrency int
	// MaxTargets limits normalized IP/CIDR and invalid input result entries.
	// Values <= 0 use 65,536.
	MaxTargets int
}

// BatchHostDiscoveryResult contains standalone host-discovery results in
// normalized target order.
type BatchHostDiscoveryResult struct {
	Results []TargetHostDiscoveryResult
}

// TargetHostDiscoveryResult is the standalone discovery outcome for one IP.
type TargetHostDiscoveryResult struct {
	// Target is the trimmed, de-duplicated IP or CIDR-expanded IP processed.
	Target string
	// ResolvedIP is the IP address supplied to the discovery probes. It is empty
	// for invalid input.
	ResolvedIP string
	// Matched reports whether a host liveness signal was confirmed.
	Matched bool
	// Method identifies the matching probe mode when Matched is true.
	Method string
	// Error contains an input, probe, or cancellation failure. A normal no-signal
	// result leaves both Method and Error empty.
	Error string
}

// TargetScanResult 表示单个目标在批量扫描中的结果。
type TargetScanResult struct {
	// Target 是本次处理的原始目标。
	Target string
	// Result 是该目标的扫描结果；如果扫描失败则为 nil。
	Result *ScanResult
	// Error 是该目标扫描失败时的错误信息；成功时为空。
	Error string
}

type ScanMeta struct {
	// OpenPorts 是扫描范围内被判定为开放的端口总数。
	OpenPorts int
	// FingerprintedOpenPorts 是开放端口中实际完成深度服务识别的数量。
	FingerprintedOpenPorts int
	// SkippedFingerprintPorts 是因达到指纹识别上限而被跳过深度识别的开放端口数量。
	SkippedFingerprintPorts int
	// SuspectedHoneypot 表示该目标是否命中疑似蜜罐/伪全开判定规则。
	SuspectedHoneypot bool
	// HoneypotReason 是疑似蜜罐判定命中的具体原因文本。
	HoneypotReason string
}

type PortResult struct {
	// Port 是当前结果对应的端口号。
	Port int
	// Open 表示该端口是否开放。
	Open bool
	// Service 是识别出的服务名，如 ssh、http、mysql。
	Service string
	// Version 是识别出的服务版本信息。
	Version string
	// Banner 是服务返回的原始特征文本。
	Banner string
	// Subject 是 TLS 证书主题等扩展识别信息。
	Subject string
	// DNSNames 是 TLS 证书 SAN 中提取出的域名列表。
	DNSNames []string
}

type HomepageResult struct {
	// URL 是首页识别最终访问成功的地址。
	URL string
	// Title 是页面标题。
	Title string
	// HTMLHash 是首页 HTML 内容指纹。
	HTMLHash string
	// FaviconHash 是站点 favicon 指纹。
	FaviconHash string
	// ICP 是首页提取出的备案信息。
	ICP string
	// Response 是首页的原始响应信息。
	Response HomepageResponse
}

type HomepageResponse struct {
	// HeaderMap 是格式化后的完整响应头文本，便于前端直接整体展示。
	HeaderMap string
	// Header 是首页响应头及状态元信息。
	Header HomepageResponseHeader
	// Body 是首页响应体原文；默认返回完整内容，可通过选项截断。
	Body string
}

type HomepageResponseHeader struct {
	// StatusCode 是首页 HTTP 状态码。
	StatusCode int
	// ContentLength 是首页响应体长度。
	ContentLength int64
	// ContentType 是响应头中的 Content-Type。
	ContentType string
	// Server 是响应头中的服务端标识。
	Server string
	// RedirectChain 是请求过程中经历的重定向链。
	RedirectChain []string
}

type HomepageOptions struct {
	// IncludeHeaders 控制是否在结果中生成 HeaderMap。
	IncludeHeaders bool
	// MaxBodyBytes 控制返回体的最大长度；小于等于 0 表示返回完整 body。
	MaxBodyBytes int
}

type DirResult struct {
	// Target 是目录爆破目标的原始 host。
	Target string
	// ResolvedIP 是目标 host 解析后的 IP。
	ResolvedIP string
	// Port 是本次目录爆破实际访问的端口。
	Port int
	// Homepage 是目录爆破之前探测到的首页信息。
	Homepage *HomepageResult
	// Paths 是目录爆破识别出的有效路径列表。
	Paths []PathResult
}

type DirBruteLevel string

const (
	DirBruteSimple DirBruteLevel = "simple"
	DirBruteNormal DirBruteLevel = "normal"
	DirBruteDiff   DirBruteLevel = "diff"
)

type DirBruteOptions struct {
	// Enable 控制是否启用目录爆破。
	Enable bool
	// Level 指定内置字典级别。
	Level DirBruteLevel
	// CustomDictFile 指定自定义字典文件路径。
	CustomDictFile string
	// MaxPaths 限制最多加载多少条字典路径，0 表示不限制。
	MaxPaths int
	// Concurrency 控制目录爆破阶段的并发数。
	Concurrency int
}

type PathResult struct {
	// URL 是识别出的有效路径完整地址。
	URL string
	// Title 是该路径页面的标题。
	Title string
	// StatusCode 是该路径响应的 HTTP 状态码。
	StatusCode int
	// ContentLength 是该路径响应体长度。
	ContentLength int64
	// HTMLHash 是该路径页面的 HTML 内容指纹。
	HTMLHash string
}
