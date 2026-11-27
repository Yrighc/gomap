package result

import "testing"

func TestParseStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw    string
		want   Status
		wantOK bool
	}{
		{raw: "completed", want: StatusCompleted, wantOK: true},
		{raw: "matched", want: StatusMatched, wantOK: true},
		{raw: "interrupted", want: StatusInterrupted, wantOK: true},
		{raw: "canceled", want: StatusCanceled, wantOK: true},
		{raw: "skipped", want: StatusSkipped, wantOK: true},
		{raw: "unknown", wantOK: false},
	}

	for _, tt := range tests {
		got, ok := ParseStatus(tt.raw)
		if ok != tt.wantOK || got != tt.want {
			t.Fatalf("ParseStatus(%q) = (%q, %v), want (%q, %v)", tt.raw, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestParseFindingType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		raw    string
		want   FindingType
		wantOK bool
	}{
		{name: "snake case credential", raw: "credential_valid", want: FindingTypeCredentialValid, wantOK: true},
		{name: "hyphen case credential", raw: "credential-valid", want: FindingTypeCredentialValid, wantOK: true},
		{name: "snake case unauthorized", raw: "unauthorized_access", want: FindingTypeUnauthorizedAccess, wantOK: true},
		{name: "hyphen case unauthorized", raw: "unauthorized-access", want: FindingTypeUnauthorizedAccess, wantOK: true},
		{name: "unknown finding type", raw: "maybe", wantOK: false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := ParseFindingType(tt.raw)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if got != tt.want {
				t.Fatalf("got = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseErrorCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		raw    string
		want   ErrorCode
		wantOK bool
	}{
		{name: "timeout", raw: "timeout", want: ErrorCodeTimeout, wantOK: true},
		{name: "insufficient confirmation", raw: "insufficient_confirmation", want: ErrorCodeInsufficientConfirmation, wantOK: true},
		{name: "hyphen case normalized", raw: "insufficient-confirmation", want: ErrorCodeInsufficientConfirmation, wantOK: true},
		{name: "credentials", raw: "credentials", want: ErrorCodeCredentials, wantOK: true},
		{name: "configuration", raw: "configuration", want: ErrorCodeConfiguration, wantOK: true},
		{name: "unknown error code", raw: "mystery", wantOK: false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := ParseErrorCode(tt.raw)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if got != tt.want {
				t.Fatalf("got = %q, want %q", got, tt.want)
			}
		})
	}
}
