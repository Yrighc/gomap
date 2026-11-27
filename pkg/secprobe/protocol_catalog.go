package secprobe

import (
	"fmt"
	"strings"
	"sync"

	"github.com/yrighc/gomap/pkg/secprobe/metadata"
)

type ProtocolSpec struct {
	Name               string
	Aliases            []string
	Ports              []int
	DefaultUsers       []string
	PasswordSource     string
	ProbeKinds         []ProbeKind
	SupportsEnrichment bool
}

var metadataSpecLoader = metadata.LoadBuiltin

var (
	builtinMetadataSpecsOnce sync.Once
	builtinMetadataSpecs     map[string]metadata.Spec
	builtinMetadataSpecsErr  error
)

func LookupProtocolSpec(service string, port int) (ProtocolSpec, bool) {
	rawToken := rawProtocolToken(service)
	token := normalizeProtocolToken(service)
	spec, ok, err := lookupMetadataProtocolSpec(rawToken, token, port)
	if err != nil {
		panic(fmt.Errorf("load secprobe metadata: %w", err))
	}
	return spec, ok
}

func lookupMetadataProtocolSpec(rawToken, token string, port int) (ProtocolSpec, bool, error) {
	specs, err := builtinMetadataSpecsOnceValue()
	if err != nil {
		return ProtocolSpec{}, false, err
	}

	if rawToken != "" {
		for _, spec := range specs {
			if spec.Name == rawToken || containsString(spec.Aliases, rawToken) {
				protocolSpec := fromMetadataSpec(spec)
				if !tokenSupportsPort(rawToken, port) {
					return ProtocolSpec{}, false, nil
				}
				if port != 0 && requiresStrictPortMatch(protocolSpec.Name) && !specSupportsPort(protocolSpec, port) {
					return ProtocolSpec{}, false, nil
				}
				return protocolSpec, true, nil
			}
		}
	}

	if token != "" {
		for _, spec := range specs {
			if spec.Name == token || containsString(spec.Aliases, token) {
				protocolSpec := fromMetadataSpec(spec)
				if rawToken != "" && !tokenSupportsPort(rawToken, port) {
					return ProtocolSpec{}, false, nil
				}
				if port != 0 && requiresStrictPortMatch(protocolSpec.Name) && !specSupportsPort(protocolSpec, port) {
					return ProtocolSpec{}, false, nil
				}
				return protocolSpec, true, nil
			}
		}
	}

	if port != 0 {
		for _, spec := range specs {
			if containsPort(spec.Ports, port) {
				return fromMetadataSpec(spec), true, nil
			}
		}
	}

	return ProtocolSpec{}, false, nil
}

func ProtocolSupportsKind(service string, kind ProbeKind) bool {
	spec, ok := LookupProtocolSpec(service, 0)
	if !ok {
		return false
	}
	for _, declared := range spec.ProbeKinds {
		if declared == kind {
			return true
		}
	}
	return false
}

func rawProtocolToken(service string) string {
	service = strings.ToLower(strings.TrimSpace(service))
	return strings.TrimSuffix(service, "?")
}

func normalizeProtocolToken(service string) string {
	service = rawProtocolToken(service)
	service = strings.TrimSuffix(service, "/ssl")
	return service
}

func requiresStrictPortMatch(name string) bool {
	return name == "oracle" || name == "snmp"
}

func specSupportsPort(spec ProtocolSpec, port int) bool {
	for _, candidatePort := range spec.Ports {
		if candidatePort == port {
			return true
		}
	}
	return false
}

func tokenSupportsPort(token string, port int) bool {
	if port == 0 {
		return true
	}
	if required, ok := secureAliasPort(token); ok {
		return port == required
	}
	return true
}

func secureAliasPort(token string) (int, bool) {
	switch token {
	case "imaps", "imap/ssl":
		return 993, true
	case "pop3s", "pop3/ssl":
		return 995, true
	case "ldaps":
		return 636, true
	default:
		return 0, false
	}
}

func fromMetadataSpec(spec metadata.Spec) ProtocolSpec {
	probeKinds := make([]ProbeKind, 0, 2)
	if spec.Capabilities.Credential {
		probeKinds = append(probeKinds, ProbeKindCredential)
	}
	if spec.Capabilities.Unauthorized {
		probeKinds = append(probeKinds, ProbeKindUnauthorized)
	}

	return ProtocolSpec{
		Name:               spec.Name,
		Aliases:            append([]string(nil), spec.Aliases...),
		Ports:              append([]int(nil), spec.Ports...),
		DefaultUsers:       append([]string(nil), spec.Dictionary.DefaultUsers...),
		PasswordSource:     spec.Dictionary.PasswordSource,
		ProbeKinds:         probeKinds,
		SupportsEnrichment: spec.Capabilities.Enrichment,
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func containsPort(values []int, target int) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func builtinMetadataSpecsOnceValue() (map[string]metadata.Spec, error) {
	builtinMetadataSpecsOnce.Do(func() {
		builtinMetadataSpecs, builtinMetadataSpecsErr = metadataSpecLoader()
	})
	return builtinMetadataSpecs, builtinMetadataSpecsErr
}

func resetBuiltinMetadataSpecsForTest() {
	builtinMetadataSpecsOnce = sync.Once{}
	builtinMetadataSpecs = nil
	builtinMetadataSpecsErr = nil
}
