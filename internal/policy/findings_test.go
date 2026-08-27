package policy

import (
	"testing"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

func TestEvaluateOrgActionsPermissions(t *testing.T) {
	tests := []struct {
		name      string
		collected *ghinternal.OrgActionsPermissions
		policy    Policy
		want      Status
	}{
		{
			name:      "compliant",
			collected: &ghinternal.OrgActionsPermissions{AllowedActions: "selected"},
			policy:    Policy{Org: OrgPolicy{AllowedActions: "selected"}},
			want:      StatusPass,
		},
		{
			name:      "non-compliant",
			collected: &ghinternal.OrgActionsPermissions{AllowedActions: "all"},
			policy:    Policy{Org: OrgPolicy{AllowedActions: "selected"}},
			want:      StatusFail,
		},
		{
			name:      "403 is reported unknown, never coerced to pass or fail",
			collected: &ghinternal.OrgActionsPermissions{Unknown: true},
			policy:    Policy{Org: OrgPolicy{AllowedActions: "selected"}},
			want:      StatusUnknown,
		},
		{
			name:      "unknown takes precedence even if zero-value fields would otherwise match",
			collected: &ghinternal.OrgActionsPermissions{Unknown: true, AllowedActions: ""},
			policy:    Policy{Org: OrgPolicy{AllowedActions: ""}},
			want:      StatusUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluateOrgActionsPermissions(tt.collected, tt.policy)
			if got.Status != tt.want {
				t.Errorf("status = %q, want %q (detail: %q)", got.Status, tt.want, got.Detail)
			}
		})
	}
}
