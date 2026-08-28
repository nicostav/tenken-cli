package policy

import (
	"testing"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

func TestEvaluateRunners(t *testing.T) {
	t.Run("policy not requiring ephemeral yields no findings", func(t *testing.T) {
		collected := &ghinternal.RunnerList{Runners: []ghinternal.Runner{{Name: "r1", Ephemeral: false}}}
		findings := EvaluateRunners(collected, Policy{})
		if findings != nil {
			t.Fatalf("got %+v, want nil", findings)
		}
	})

	pol := Policy{Runners: RunnersPolicy{RequireEphemeral: true}}

	t.Run("ephemeral runner passes", func(t *testing.T) {
		collected := &ghinternal.RunnerList{Runners: []ghinternal.Runner{{Name: "r1", Ephemeral: true}}}
		findings := EvaluateRunners(collected, pol)
		if len(findings) != 1 || findings[0].Status != StatusPass || findings[0].Target != "r1" {
			t.Fatalf("got %+v, want a single passing finding for r1", findings)
		}
	})

	t.Run("non-ephemeral runner fails", func(t *testing.T) {
		collected := &ghinternal.RunnerList{Runners: []ghinternal.Runner{{Name: "r1", Ephemeral: false}}}
		findings := EvaluateRunners(collected, pol)
		if len(findings) != 1 || findings[0].Status != StatusFail {
			t.Fatalf("got %+v, want a single failing finding", findings)
		}
	})

	t.Run("403 is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		findings := EvaluateRunners(&ghinternal.RunnerList{Unknown: true}, pol)
		if len(findings) != 1 || findings[0].Status != StatusUnknown {
			t.Fatalf("got %+v, want a single StatusUnknown finding", findings)
		}
	})
}
