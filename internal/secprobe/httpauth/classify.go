package httpauth

import (
	"strings"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	"github.com/yrighc/gomap/pkg/secprobe/result"
)

func ClassifyTransportError(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "dial"),
		strings.Contains(text, "connect"),
		strings.Contains(text, "refused"),
		strings.Contains(text, "connection"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "eof"),
		strings.Contains(text, "tls"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
