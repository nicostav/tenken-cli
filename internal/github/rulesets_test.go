package github

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	gogithub "github.com/google/go-github/v90/github"

	"github.com/nicostav/tenken-cli/internal/scm"
)

// route maps "path" -> (status, body). Unlisted paths return 404.
type route struct {
	status int
	body   string
}

func testClient(t *testing.T, routes map[string]route) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt, ok := routes[r.URL.Path]
		if !ok {
			rt = route{http.StatusNotFound, `{"message":"Not Found"}`}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rt.status)
		_, _ = w.Write([]byte(rt.body))
	}))
	t.Cleanup(srv.Close)
	base := srv.URL + "/"
	gh, err := gogithub.NewClient(gogithub.WithURLs(&base, &base))
	if err != nil {
		t.Fatal(err)
	}
	return &Client{gh: gh}
}

const (
	classicPath = "/repos/o/r/branches/main/protection"
	rulesPath   = "/repos/o/r/rules/branches/main"
	rulesetPath = "/repos/o/r/rulesets/7"
)

func meta(typ string) string {
	return `{"type":"` + typ + `","ruleset_source_type":"Repository","ruleset_source":"o/r","ruleset_id":7`
}

func TestGetBranchProtection_RulesetOnly(t *testing.T) {
	rules := `[` +
		meta("pull_request") + `,"parameters":{"required_approving_review_count":2,"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true}},` +
		meta("non_fast_forward") + `},` +
		meta("deletion") + `},` +
		meta("required_signatures") + `}]`
	c := testClient(t, map[string]route{
		rulesPath:   {200, rules},
		rulesetPath: {200, `{"id":7,"name":"main","bypass_actors":[]}`},
	})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	want := scm.BranchProtection{
		Branch: "main", Protected: true, RequirePullRequest: true,
		RequiredApprovingReviewCount: 2, DismissStaleReviews: true,
		RequireCodeOwnerReviews: true, EnforceAdmins: true,
		RequireSignedCommits: true,
	}
	if !reflect.DeepEqual(*bp, want) {
		t.Errorf("got %+v\nwant %+v", *bp, want)
	}
}

func TestGetBranchProtection_RulesetWithBypassDoesNotEnforceAdmins(t *testing.T) {
	c := testClient(t, map[string]route{
		rulesPath:   {200, `[` + meta("deletion") + `}]`},
		rulesetPath: {200, `{"id":7,"bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]}`},
	})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !bp.Protected || bp.EnforceAdmins || bp.AllowDeletions || !bp.AllowForcePushes {
		t.Errorf("unexpected result %+v", *bp)
	}
}

func TestGetBranchProtection_NoClassicNoRulesIsUnprotected(t *testing.T) {
	c := testClient(t, map[string]route{rulesPath: {200, `[]`}})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	if bp.Protected || bp.Unknown {
		t.Errorf("want verified unprotected, got %+v", *bp)
	}
}

func TestGetBranchProtection_PatternRulesDoNotProtect(t *testing.T) {
	c := testClient(t, map[string]route{
		rulesPath: {200, `[{"type":"commit_message_pattern","ruleset_source_type":"Repository","ruleset_source":"o/r","ruleset_id":7,"parameters":{"operator":"regex","pattern":"x"}}]`},
	})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	if bp.Protected {
		t.Errorf("pattern-only ruleset must not count as protected: %+v", *bp)
	}
}

func TestGetBranchProtection_ClassicAndRulesetTakeStrictest(t *testing.T) {
	classic := `{"required_pull_request_reviews":{"required_approving_review_count":1,"dismiss_stale_reviews":true},
		"enforce_admins":{"enabled":false},"allow_force_pushes":{"enabled":true},"allow_deletions":{"enabled":true}}`
	rules := `[` + meta("pull_request") + `,"parameters":{"required_approving_review_count":3}},` + meta("non_fast_forward") + `}]`
	c := testClient(t, map[string]route{
		classicPath: {200, classic},
		rulesPath:   {200, rules},
		rulesetPath: {200, `{"id":7,"bypass_actors":[{"actor_id":1}]}`},
	})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case bp.RequiredApprovingReviewCount != 3:
		t.Errorf("approvals = %d, want 3 (max)", bp.RequiredApprovingReviewCount)
	case !bp.DismissStaleReviews:
		t.Error("dismiss_stale from classic was lost")
	case bp.AllowForcePushes:
		t.Error("ruleset non_fast_forward should block force pushes")
	case !bp.AllowDeletions:
		t.Error("deletions only blocked by neither source; should stay allowed")
	case bp.EnforceAdmins:
		t.Error("ruleset has bypass actors; admins not enforced")
	}
}

func TestGetBranchProtection_RulesForbiddenWithoutClassicIsUnknown(t *testing.T) {
	c := testClient(t, map[string]route{rulesPath: {403, `{"message":"nope"}`}})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !bp.Unknown || !strings.Contains(bp.UnknownReason, "nope") {
		t.Errorf("want Unknown with reason, got %+v", *bp)
	}
}

func TestGetBranchProtection_RulesForbiddenKeepsClassic(t *testing.T) {
	c := testClient(t, map[string]route{
		classicPath: {200, `{"enforce_admins":{"enabled":true}}`},
		rulesPath:   {403, `{"message":"nope"}`},
	})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	if bp.Unknown || !bp.Protected || !bp.EnforceAdmins {
		t.Errorf("classic result should survive, got %+v", *bp)
	}
}

func TestGetBranchProtection_ClassicForbiddenIsUnknown(t *testing.T) {
	c := testClient(t, map[string]route{classicPath: {403, `{"message":"upgrade"}`}})
	bp, err := c.GetBranchProtection(t.Context(), "o", "r", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !bp.Unknown {
		t.Errorf("want Unknown, got %+v", *bp)
	}
}
