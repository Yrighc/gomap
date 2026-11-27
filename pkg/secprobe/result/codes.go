package result

import "strings"

type Status string

const (
	StatusCompleted   Status = "completed"
	StatusMatched     Status = "matched"
	StatusInterrupted Status = "interrupted"
	StatusCanceled    Status = "canceled"
	StatusSkipped     Status = "skipped"
)

type ErrorCode string

const (
	ErrorCodeAuthentication           ErrorCode = "authentication"
	ErrorCodeConnection               ErrorCode = "connection"
	ErrorCodeTimeout                  ErrorCode = "timeout"
	ErrorCodeCanceled                 ErrorCode = "canceled"
	ErrorCodeInsufficientConfirmation ErrorCode = "insufficient_confirmation"
	ErrorCodeCredentials              ErrorCode = "credentials"
	ErrorCodeConfiguration            ErrorCode = "configuration"
)

type FindingType string

const (
	FindingTypeCredentialValid    FindingType = "credential_valid"
	FindingTypeUnauthorizedAccess FindingType = "unauthorized_access"
)

func ParseStatus(raw string) (Status, bool) {
	switch normalizeCode(raw) {
	case string(StatusCompleted):
		return StatusCompleted, true
	case string(StatusMatched):
		return StatusMatched, true
	case string(StatusInterrupted):
		return StatusInterrupted, true
	case string(StatusCanceled):
		return StatusCanceled, true
	case string(StatusSkipped):
		return StatusSkipped, true
	default:
		return "", false
	}
}

func ParseErrorCode(raw string) (ErrorCode, bool) {
	switch normalizeCode(raw) {
	case string(ErrorCodeAuthentication):
		return ErrorCodeAuthentication, true
	case string(ErrorCodeConnection):
		return ErrorCodeConnection, true
	case string(ErrorCodeTimeout):
		return ErrorCodeTimeout, true
	case string(ErrorCodeCanceled):
		return ErrorCodeCanceled, true
	case string(ErrorCodeInsufficientConfirmation):
		return ErrorCodeInsufficientConfirmation, true
	case string(ErrorCodeCredentials):
		return ErrorCodeCredentials, true
	case string(ErrorCodeConfiguration):
		return ErrorCodeConfiguration, true
	default:
		return "", false
	}
}

func ParseFindingType(raw string) (FindingType, bool) {
	switch normalizeCode(raw) {
	case string(FindingTypeCredentialValid):
		return FindingTypeCredentialValid, true
	case string(FindingTypeUnauthorizedAccess):
		return FindingTypeUnauthorizedAccess, true
	default:
		return "", false
	}
}

func normalizeCode(raw string) string {
	return strings.ReplaceAll(strings.TrimSpace(raw), "-", "_")
}
