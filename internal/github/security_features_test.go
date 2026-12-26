package github

import (
	"strings"
	"testing"

	"github.com/nicostav/tenken-cli/internal/scm"
)

const (
	setupPath    = "/repos/o/r/code-scanning/default-setup"
	analysesPath = "/repos/o/r/code-scanning/analyses"
	fixesPath    = "/repos/o/r/automated-security-fixes"
)

func enrich(t *testing.T, routes map[string]route, r scm.Repo) scm.Repo {
	t.Helper()
	c := testClient(t, routes)
	c.authed = true
	r.Name = "r"
	c.enrichSecurityFeatures(t.Context(), "o", &r)
	return r
}

func TestCodeScanning_DefaultSetupConfigured(t *testing.T) {
	r := enrich(t, map[string]route{setupPath: {200, `{"state":"configured","languages":["go"]}`}}, scm.Repo{})
	if r.CodeScanningStatus != "enabled" || r.CodeScanningUnknownReason != "" {
		t.Errorf("got %q / %q", r.CodeScanningStatus, r.CodeScanningUnknownReason)
	}
}

func TestCodeScanning_AdvancedSetupWorkflowAnalyses(t *testing.T) {
	r := enrich(t, map[string]route{
		setupPath:    {200, `{"state":"not-configured"}`},
		analysesPath: {200, `[{"ref":"refs/heads/main","tool":{"name":"CodeQL"}}]`},
	}, scm.Repo{})
	if r.CodeScanningStatus != "enabled" {
		t.Errorf("CodeQL workflow analysis should count as enabled, got %q", r.CodeScanningStatus)
	}
}

func TestCodeScanning_SettingsEnabledSkipsCalls(t *testing.T) {
	// No routes: any request would 404 and flip the result.
	r := enrich(t, nil, scm.Repo{CodeScanningStatus: "enabled", DependabotSecurityUpdatesStatus: "enabled"})
	if r.CodeScanningStatus != "enabled" || r.DependabotSecurityUpdatesStatus != "enabled" {
		t.Errorf("got %+v", r)
	}
}

func TestCodeScanning_NothingConfiguredIsDisabled(t *testing.T) {
	r := enrich(t, map[string]route{
		setupPath:    {200, `{"state":"not-configured"}`},
		analysesPath: {404, `{"message":"no analysis found"}`},
	}, scm.Repo{})
	if r.CodeScanningStatus != "disabled" || r.CodeScanningUnknownReason != "" {
		t.Errorf("got %q / %q", r.CodeScanningStatus, r.CodeScanningUnknownReason)
	}
}

func TestCodeScanning_AnalysesForbiddenStillVerifiedDisabled(t *testing.T) {
	r := enrich(t, map[string]route{
		setupPath:    {200, `{"state":"not-configured"}`},
		analysesPath: {403, `{"message":"Advanced Security must be enabled"}`},
	}, scm.Repo{})
	if r.CodeScanningStatus != "disabled" {
		t.Errorf("got %q", r.CodeScanningStatus)
	}
}

func TestCodeScanning_DefaultSetupForbiddenIsUnknown(t *testing.T) {
	r := enrich(t, map[string]route{
		setupPath:    {403, `{"message":"Resource not accessible by personal access token"}`},
		analysesPath: {404, `{"message":"no analysis found"}`},
	}, scm.Repo{})
	if r.CodeScanningStatus != "" || !strings.Contains(r.CodeScanningUnknownReason, "not accessible") {
		t.Errorf("want unknown with reason, got %q / %q", r.CodeScanningStatus, r.CodeScanningUnknownReason)
	}
}

func TestCodeScanning_DefaultSetupForbiddenButAnalysesPresentIsEnabled(t *testing.T) {
	r := enrich(t, map[string]route{
		setupPath:    {403, `{"message":"forbidden"}`},
		analysesPath: {200, `[{"ref":"refs/heads/main"}]`},
	}, scm.Repo{})
	if r.CodeScanningStatus != "enabled" {
		t.Errorf("got %q", r.CodeScanningStatus)
	}
}

func TestDependabot_Enabled(t *testing.T) {
	r := enrich(t, map[string]route{fixesPath: {200, `{"enabled":true,"paused":false}`}}, scm.Repo{})
	if r.DependabotSecurityUpdatesStatus != "enabled" {
		t.Errorf("got %q", r.DependabotSecurityUpdatesStatus)
	}
}

func TestDependabot_DisabledAnd404(t *testing.T) {
	for name, rt := range map[string]route{
		"false": {200, `{"enabled":false,"paused":false}`},
		"404":   {404, `{"message":"Not Found"}`},
	} {
		t.Run(name, func(t *testing.T) {
			r := enrich(t, map[string]route{fixesPath: rt}, scm.Repo{})
			if r.DependabotSecurityUpdatesStatus != "disabled" || r.DependabotSecurityUpdatesUnknownReason != "" {
				t.Errorf("got %q / %q", r.DependabotSecurityUpdatesStatus, r.DependabotSecurityUpdatesUnknownReason)
			}
		})
	}
}

func TestDependabot_ForbiddenIsUnknown(t *testing.T) {
	r := enrich(t, map[string]route{fixesPath: {403, `{"message":"needs admin"}`}}, scm.Repo{})
	if r.DependabotSecurityUpdatesStatus != "" || !strings.Contains(r.DependabotSecurityUpdatesUnknownReason, "needs admin") {
		t.Errorf("got %q / %q", r.DependabotSecurityUpdatesStatus, r.DependabotSecurityUpdatesUnknownReason)
	}
}

func TestEnrich_SkippedWhenUnauthenticated(t *testing.T) {
	c := testClient(t, map[string]route{setupPath: {200, `{"state":"configured"}`}})
	r := scm.Repo{Name: "r"}
	c.enrichSecurityFeatures(t.Context(), "o", &r)
	if r.CodeScanningStatus != "" {
		t.Errorf("anonymous client must not make extra calls, got %q", r.CodeScanningStatus)
	}
}
