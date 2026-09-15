package policy

import (
	"testing"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

func TestEvaluateOrgActionsPermissions(t *testing.T) {
	tests := []struct {
		name      string
		collected *scm.OrgActionsPermissions
		policy    Policy
		want      Status
	}{
		{
			name:      "compliant",
			collected: &scm.OrgActionsPermissions{AllowedActions: "selected"},
			policy:    Policy{Org: OrgPolicy{AllowedActions: "selected"}},
			want:      StatusPass,
		},
		{
			name:      "non-compliant",
			collected: &scm.OrgActionsPermissions{AllowedActions: "all"},
			policy:    Policy{Org: OrgPolicy{AllowedActions: "selected"}},
			want:      StatusFail,
		},
		{
			name:      "403 is reported unknown, never coerced to pass or fail",
			collected: &scm.OrgActionsPermissions{Unknown: true},
			policy:    Policy{Org: OrgPolicy{AllowedActions: "selected"}},
			want:      StatusUnknown,
		},
		{
			name:      "unknown takes precedence even if zero-value fields would otherwise match",
			collected: &scm.OrgActionsPermissions{Unknown: true, AllowedActions: ""},
			policy:    Policy{Org: OrgPolicy{AllowedActions: ""}},
			want:      StatusUnknown,
		},
		{
			name:      "not applicable on a provider with no org-wide Actions policy is never coerced to unknown or pass/fail",
			collected: &scm.OrgActionsPermissions{NotApplicable: true},
			policy:    Policy{Org: OrgPolicy{AllowedActions: "selected"}},
			want:      StatusNotApplicable,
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
