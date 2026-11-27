package secprobe

import (
	"strings"

	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
)

type Registry struct {
	atomicCredentials   map[string]registrybridge.CredentialAuthenticator
	atomicUnauthorizeds map[string]registrybridge.UnauthorizedChecker
}

func NewRegistry() *Registry {
	return &Registry{
		atomicCredentials:   make(map[string]registrybridge.CredentialAuthenticator),
		atomicUnauthorizeds: make(map[string]registrybridge.UnauthorizedChecker),
	}
}

func (r *Registry) RegisterAtomicCredential(protocol string, auth registrybridge.CredentialAuthenticator) {
	if r == nil || auth == nil {
		return
	}
	r.ensureAtomic()
	if name := canonicalRegistryProtocol(protocol); name != "" {
		r.atomicCredentials[name] = auth
	}
}

func (r *Registry) RegisterAtomicUnauthorized(protocol string, checker registrybridge.UnauthorizedChecker) {
	if r == nil || checker == nil {
		return
	}
	r.ensureAtomic()
	if name := canonicalRegistryProtocol(protocol); name != "" {
		r.atomicUnauthorizeds[name] = checker
	}
}

func (r *Registry) lookupAtomicCredential(candidate SecurityCandidate) (registrybridge.CredentialAuthenticator, bool) {
	if r == nil {
		return nil, false
	}
	r.ensureAtomic()
	auth, ok := r.atomicCredentials[canonicalCandidateProtocol(candidate)]
	return auth, ok
}

func (r *Registry) lookupAtomicUnauthorized(candidate SecurityCandidate) (registrybridge.UnauthorizedChecker, bool) {
	if r == nil {
		return nil, false
	}
	r.ensureAtomic()
	checker, ok := r.atomicUnauthorizeds[canonicalCandidateProtocol(candidate)]
	return checker, ok
}

func (r *Registry) ensureAtomic() {
	if r.atomicCredentials == nil {
		r.atomicCredentials = make(map[string]registrybridge.CredentialAuthenticator)
	}
	if r.atomicUnauthorizeds == nil {
		r.atomicUnauthorizeds = make(map[string]registrybridge.UnauthorizedChecker)
	}
}

func canonicalCandidateProtocol(candidate SecurityCandidate) string {
	if spec, ok := LookupProtocolSpec(candidate.Service, candidate.Port); ok {
		return canonicalProtocolToken(spec.Name)
	}
	if spec, ok := LookupProtocolSpec(candidate.Service, 0); ok && requiresStrictPortMatch(spec.Name) {
		return ""
	}
	return canonicalProtocolToken(candidate.Service)
}

func canonicalProtocolToken(protocol string) string {
	return strings.ToLower(strings.TrimSpace(protocol))
}

func canonicalRegistryProtocol(protocol string) string {
	if spec, ok := LookupProtocolSpec(protocol, 0); ok {
		return canonicalProtocolToken(spec.Name)
	}
	return canonicalProtocolToken(protocol)
}

func (r *Registry) hasCapability(candidate SecurityCandidate, kind ProbeKind) bool {
	switch kind {
	case ProbeKindCredential:
		_, ok := r.lookupAtomicCredential(candidate)
		return ok
	case ProbeKindUnauthorized:
		_, ok := r.lookupAtomicUnauthorized(candidate)
		return ok
	default:
		return false
	}
}
