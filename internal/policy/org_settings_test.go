package policy

import (
	"testing"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

func TestEvaluateOrgSettings(t *testing.T) {
	pol := Policy{Org: OrgPolicy{DefaultRepositoryPermission: "read", RequireTwoFactorAuthentication: true}}

	tests := []struct {
		name      string
		collected *scm.OrgSettings
		wantAll   Status // expected status for every returned finding
	}{
		{
			name:      "compliant",
			collected: &scm.OrgSettings{DefaultRepositoryPermission: "read", TwoFactorRequirementEnabled: true},
			wantAll:   StatusPass,
		},
		{
			name:      "403 is reported unknown, never coerced to pass or fail",
			collected: &scm.OrgSettings{Unknown: true},
			wantAll:   StatusUnknown,
		},
		{
			name:      "not applicable on a provider with no org-level default permission/2FA setting is never coerced to unknown or pass/fail",
			collected: &scm.OrgSettings{NotApplicable: true},
			wantAll:   StatusNotApplicable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := EvaluateOrgSettings(tt.collected, pol)
			if len(findings) == 0 {
				t.Fatal("expected at least one finding")
			}
			for _, f := range findings {
				if f.Status != tt.wantAll {
					t.Errorf("check %s: status = %q, want %q", f.Check, f.Status, tt.wantAll)
				}
			}
		})
	}

	t.Run("wrong default permission fails only that check", func(t *testing.T) {
		findings := EvaluateOrgSettings(&scm.OrgSettings{DefaultRepositoryPermission: "write", TwoFactorRequirementEnabled: true}, pol)
		for _, f := range findings {
			switch f.Check {
			case "org.default_repository_permission":
				if f.Status != StatusFail {
					t.Errorf("status = %q, want fail", f.Status)
				}
			case "org.require_two_factor_authentication":
				if f.Status != StatusPass {
					t.Errorf("status = %q, want pass", f.Status)
				}
			}
		}
	})
}

func TestEvaluateOutsideCollaborators(t *testing.T) {
	max := 5
	pol := Policy{Org: OrgPolicy{OutsideCollaboratorsMax: &max}}

	t.Run("no threshold configured yields no findings", func(t *testing.T) {
		findings := EvaluateOutsideCollaborators(&scm.OutsideCollaborators{Count: 100}, Policy{})
		if findings != nil {
			t.Fatalf("got %+v, want nil", findings)
		}
	})

	t.Run("within threshold passes", func(t *testing.T) {
		findings := EvaluateOutsideCollaborators(&scm.OutsideCollaborators{Count: 3}, pol)
		if len(findings) != 1 || findings[0].Status != StatusPass {
			t.Fatalf("got %+v, want a single passing finding", findings)
		}
	})

	t.Run("over threshold fails", func(t *testing.T) {
		findings := EvaluateOutsideCollaborators(&scm.OutsideCollaborators{Count: 6}, pol)
		if len(findings) != 1 || findings[0].Status != StatusFail {
			t.Fatalf("got %+v, want a single failing finding", findings)
		}
	})

	t.Run("403 is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		findings := EvaluateOutsideCollaborators(&scm.OutsideCollaborators{Unknown: true}, pol)
		if len(findings) != 1 || findings[0].Status != StatusUnknown {
			t.Fatalf("got %+v, want a single StatusUnknown finding", findings)
		}
	})

	t.Run("not applicable on a provider with no org-wide outside-collaborator count is never coerced to unknown or pass/fail", func(t *testing.T) {
		findings := EvaluateOutsideCollaborators(&scm.OutsideCollaborators{NotApplicable: true}, pol)
		if len(findings) != 1 || findings[0].Status != StatusNotApplicable {
			t.Fatalf("got %+v, want a single StatusNotApplicable finding", findings)
		}
	})
}
