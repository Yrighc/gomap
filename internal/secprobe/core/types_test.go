package core

import (
	"encoding/json"
	"testing"

	"github.com/yrighc/gomap/pkg/secprobe/result"
)

func TestSecurityResultJSONIncludesStructuredStatusAndErrorCode(t *testing.T) {
	item := SecurityResult{
		Target:      "example.com",
		ResolvedIP:  "127.0.0.1",
		Port:        22,
		Service:     "ssh",
		ProbeKind:   ProbeKindCredential,
		FindingType: FindingTypeCredentialValid,
		Status:      result.StatusMatched,
		Success:     true,
		Username:    "root",
		Password:    "root",
		Evidence:    "SSH authentication succeeded",
	}

	data, err := item.ToJSON(false)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}

	if got["Status"] != string(result.StatusMatched) {
		t.Fatalf("expected Status=%q, got %#v", result.StatusMatched, got["Status"])
	}
	if got["FindingType"] != string(result.FindingTypeCredentialValid) {
		t.Fatalf("expected FindingType=%q, got %#v", result.FindingTypeCredentialValid, got["FindingType"])
	}
	if _, ok := got["ErrorCode"]; !ok {
		t.Fatalf("expected ErrorCode field in JSON: %s", string(data))
	}
}
