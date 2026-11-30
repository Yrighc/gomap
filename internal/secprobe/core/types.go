package core

import (
	"io"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/result"
)

type ProbeKind string

const (
	ProbeKindCredential   ProbeKind = "credential"
	ProbeKindUnauthorized ProbeKind = "unauthorized"
)

const (
	FindingTypeCredentialValid    = result.FindingTypeCredentialValid
	FindingTypeUnauthorizedAccess = result.FindingTypeUnauthorizedAccess
)

type SecurityCandidate struct {
	Target     string
	ResolvedIP string
	Port       int
	Service    string
	Version    string
	Banner     string
}

type Credential struct {
	Username string
	Password string
}

type CredentialProbeOptions struct {
	Protocols            []string
	Concurrency          int
	PerTargetConcurrency int
	Timeout              time.Duration
	StopOnSuccess        bool
	Credentials          []Credential
	EnableUnauthorized   bool
	EnableEnrichment     bool
	// DiagnosticWriter optionally receives credential-free authentication timings.
	// Writes are serialized within a Run and synchronous; use a prompt writer.
	// Nil disables diagnostics. The diagnostic text format is not a result API.
	DiagnosticWriter io.Writer `json:"-"`
}

type SecurityResult struct {
	Target      string
	ResolvedIP  string
	Port        int
	Service     string
	ProbeKind   ProbeKind
	FindingType result.FindingType
	Status      result.Status
	Success     bool
	Username    string
	Password    string
	Evidence    string
	Enrichment  map[string]any
	Error       string
	ErrorCode   result.ErrorCode
}

type SecurityMeta struct {
	Candidates int
	Attempted  int
	Succeeded  int
	Failed     int
	Skipped    int
}

type RunResult struct {
	Meta    SecurityMeta
	Results []SecurityResult
}
