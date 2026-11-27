package strategy

import (
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/metadata"
)

type CompileInput struct {
	Target               string
	IP                   string
	Port                 int
	EnableUnauthorized   bool
	EnableEnrichment     bool
	StopOnSuccess        bool
	PerTargetConcurrency int
	Timeout              time.Duration
	Credentials          []Credential
}

func Compile(spec metadata.Spec, in CompileInput) Plan {
	capabilities := make([]Capability, 0, 2)
	if in.EnableUnauthorized && spec.Capabilities.Unauthorized {
		capabilities = append(capabilities, CapabilityUnauthorized)
	}
	if spec.Capabilities.Credential {
		capabilities = append(capabilities, CapabilityCredential)
	}

	concurrencyValue := defaultConcurrency(spec.PolicyTags.LockoutRisk)
	if in.PerTargetConcurrency > 0 {
		concurrencyValue = in.PerTargetConcurrency
	}

	return Plan{
		Target: Target{
			Host:     in.Target,
			IP:       in.IP,
			Port:     in.Port,
			Protocol: spec.Name,
		},
		Capabilities: capabilities,
		Credentials:  selectCredentialSet(spec, in),
		Execution: ExecutionPolicy{
			StopOnFirstSuccess: in.StopOnSuccess,
			ConcurrencyScope:   ConcurrencyScopePerTarget,
			ConcurrencyValue:   concurrencyValue,
			Timeout:            in.Timeout,
		},
		Results: ResultPolicy{
			CredentialSuccessType:   spec.Results.CredentialSuccessType,
			UnauthorizedSuccessType: spec.Results.UnauthorizedSuccessType,
			EnrichOnSuccess:         in.EnableEnrichment && spec.Capabilities.Enrichment,
			EvidenceProfile:         spec.Results.EvidenceProfile,
		},
	}
}

// TargetServiceKey 生成规范化“地址 + 端口 + 协议”服务键，用于目标服务并发额度隔离。
func TargetServiceKey(target Target) string {
	addr := normalizeTargetAddress(target.IP)
	if addr == "" {
		addr = normalizeTargetAddress(target.Host)
	}
	protocol := strings.ToLower(strings.TrimSpace(target.Protocol))
	return addr + "\x00" + strconv.Itoa(target.Port) + "\x00" + protocol
}

func normalizeTargetAddress(raw string) string {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return ""
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		addr = addr[1 : len(addr)-1]
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return strings.ToLower(addr)
}

func selectCredentialSet(spec metadata.Spec, in CompileInput) CredentialSet {
	set := CredentialSet{
		Source:           CredentialSourceBuiltin,
		Dictionaries:     dictionarySources(spec),
		ExpansionProfile: spec.Dictionary.ExpansionProfile,
		AllowEmptyUser:   spec.Dictionary.AllowEmptyUsername,
		AllowEmptyPass:   spec.Dictionary.AllowEmptyPassword,
	}

	if len(in.Credentials) > 0 {
		set.Source = CredentialSourceInline
		set.InlineCount = len(dedupeCredentials(in.Credentials))
		return set
	}

	return set
}

func dictionarySources(spec metadata.Spec) []string {
	passwordSource := spec.Dictionary.PasswordSource
	if passwordSource == "" {
		return nil
	}
	return []string{passwordSource}
}

func dedupeCredentials(in []Credential) []Credential {
	seen := make(map[string]struct{}, len(in))
	out := make([]Credential, 0, len(in))
	for _, cred := range in {
		key := cred.Username + "\x00" + cred.Password
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cred)
	}
	return out
}

func defaultConcurrency(lockoutRisk string) int {
	switch strings.ToLower(strings.TrimSpace(lockoutRisk)) {
	case "high":
		return 1
	case "medium":
		return 3
	case "low":
		return 10
	default:
		// 未知锁定风险保守取 1，不默认放大并发。
		return 1
	}
}
