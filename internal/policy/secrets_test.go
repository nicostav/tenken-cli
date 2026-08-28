package policy

import (
	"testing"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

func TestEvaluateSecretNames(t *testing.T) {
	pol := Policy{Secrets: SecretsPolicy{DisallowDebugVariables: []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"}}}

	t.Run("neither name present passes both checks", func(t *testing.T) {
		collected := &ghinternal.SecretNames{Names: []string{"DEPLOY_KEY", "API_URL"}}
		findings := EvaluateSecretNames(collected, pol)
		if len(findings) != 2 {
			t.Fatalf("got %d findings, want 2", len(findings))
		}
		for _, f := range findings {
			if f.Status != StatusPass {
				t.Errorf("target %s: status = %q, want pass", f.Target, f.Status)
			}
		}
	})

	t.Run("debug variable present fails only that check", func(t *testing.T) {
		collected := &ghinternal.SecretNames{Names: []string{"ACTIONS_STEP_DEBUG", "DEPLOY_KEY"}}
		findings := EvaluateSecretNames(collected, pol)
		for _, f := range findings {
			switch f.Target {
			case "ACTIONS_STEP_DEBUG":
				if f.Status != StatusFail {
					t.Errorf("status = %q, want fail", f.Status)
				}
			case "ACTIONS_RUNNER_DEBUG":
				if f.Status != StatusPass {
					t.Errorf("status = %q, want pass", f.Status)
				}
			}
		}
	})

	t.Run("403 is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		findings := EvaluateSecretNames(&ghinternal.SecretNames{Unknown: true}, pol)
		if len(findings) != 1 || findings[0].Status != StatusUnknown {
			t.Fatalf("got %+v, want a single StatusUnknown finding", findings)
		}
	})
}
