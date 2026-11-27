package secprobe

import (
	"github.com/yrighc/gomap/internal/secprobe/core"
	"github.com/yrighc/gomap/pkg/secprobe/result"
)

type ProbeKind = core.ProbeKind
type FindingType = result.FindingType
type Status = result.Status
type ErrorCode = result.ErrorCode

const (
	FindingTypeCredentialValid    = result.FindingTypeCredentialValid
	FindingTypeUnauthorizedAccess = result.FindingTypeUnauthorizedAccess
)

const (
	ProbeKindCredential   = core.ProbeKindCredential
	ProbeKindUnauthorized = core.ProbeKindUnauthorized
)

const (
	StatusCompleted   = result.StatusCompleted
	StatusMatched     = result.StatusMatched
	StatusInterrupted = result.StatusInterrupted
	StatusCanceled    = result.StatusCanceled
	StatusSkipped     = result.StatusSkipped
)

const (
	ErrorCodeAuthentication           = result.ErrorCodeAuthentication
	ErrorCodeConnection               = result.ErrorCodeConnection
	ErrorCodeTimeout                  = result.ErrorCodeTimeout
	ErrorCodeCanceled                 = result.ErrorCodeCanceled
	ErrorCodeInsufficientConfirmation = result.ErrorCodeInsufficientConfirmation
	ErrorCodeCredentials              = result.ErrorCodeCredentials
	ErrorCodeConfiguration            = result.ErrorCodeConfiguration
)

type SecurityCandidate = core.SecurityCandidate
type Credential = core.Credential
type CredentialProbeOptions = core.CredentialProbeOptions
type SecurityResult = core.SecurityResult
type SecurityMeta = core.SecurityMeta
type RunResult = core.RunResult
