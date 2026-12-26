package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"

	"github.com/nicostav/tenken-cli/internal/scm"
)

// ruleSummary is the subset of a branch's effective repository-ruleset
// rules that map onto scm.BranchProtection fields, accumulated across every
// page of GET /repos/{owner}/{repo}/rules/branches/{branch}.
//
// That endpoint returns the active rules from every ruleset (repo-level and
// org-level) that targets the branch, so it is the ruleset counterpart of
// the classic branch protection endpoint. Rulesets in "evaluate" mode are
// not included -- they don't enforce anything.
type ruleSummary struct {
	// protective is true if at least one rule that restricts how the branch
	// can change applies (pull request, status checks, deletion, force
	// push, signatures, ...). Pattern/metadata rules (commit message
	// format, file path limits, ...) don't make a branch "protected".
	protective bool

	pullRequest    bool
	approvals      int
	dismissStale   bool
	codeOwner      bool
	blockForcePush bool // non_fast_forward
	blockDeletion  bool // deletion
	signatures     bool // required_signatures

	// rulesetIDs identifies every ruleset contributing a protective rule,
	// used to look up their bypass actors.
	rulesetIDs map[int64]struct{}
}

func (s *ruleSummary) noteRuleset(m gogithub.BranchRuleMetadata) {
	s.protective = true
	if s.rulesetIDs == nil {
		s.rulesetIDs = map[int64]struct{}{}
	}
	s.rulesetIDs[m.RulesetID] = struct{}{}
}

func (s *ruleSummary) noteAll(metas []*gogithub.BranchRuleMetadata) {
	for _, m := range metas {
		if m != nil {
			s.noteRuleset(*m)
		}
	}
}

// add folds one page of rules into s.
func (s *ruleSummary) add(r *gogithub.BranchRules) {
	if r == nil {
		return
	}
	for _, pr := range r.PullRequest {
		s.noteRuleset(pr.BranchRuleMetadata)
		s.pullRequest = true
		s.approvals = max(s.approvals, pr.Parameters.RequiredApprovingReviewCount)
		s.dismissStale = s.dismissStale || pr.Parameters.DismissStaleReviewsOnPush
		s.codeOwner = s.codeOwner || pr.Parameters.RequireCodeOwnerReview
	}
	for _, m := range r.NonFastForward {
		s.noteRuleset(*m)
		s.blockForcePush = true
	}
	for _, m := range r.Deletion {
		s.noteRuleset(*m)
		s.blockDeletion = true
	}
	for _, m := range r.RequiredSignatures {
		s.noteRuleset(*m)
		s.signatures = true
	}

	// Rules that restrict the branch but have no scm.BranchProtection
	// field: they still make the branch protected.
	s.noteAll(r.RequiredLinearHistory)
	for _, x := range r.Update {
		s.noteRuleset(x.BranchRuleMetadata)
	}
	for _, x := range r.MergeQueue {
		s.noteRuleset(x.BranchRuleMetadata)
	}
	for _, x := range r.RequiredDeployments {
		s.noteRuleset(x.BranchRuleMetadata)
	}
	for _, x := range r.RequiredStatusChecks {
		s.noteRuleset(x.BranchRuleMetadata)
	}
	for _, x := range r.Workflows {
		s.noteRuleset(x.BranchRuleMetadata)
	}
	for _, x := range r.CodeScanning {
		s.noteRuleset(x.BranchRuleMetadata)
	}
}

// applyRules merges ruleset rules into bp, which already holds the classic
// branch protection result. hadClassic is whether a classic rule exists for
// the branch at all. bindsAdmins is whether every contributing ruleset has
// no bypass actors (see rulesetsBindAdmins).
//
// Classic protection and rulesets apply together, so each field takes the
// strictest value of the two sources.
func applyRules(bp *scm.BranchProtection, hadClassic bool, s ruleSummary, bindsAdmins bool) {
	if !s.protective {
		return
	}
	bp.Protected = true

	if s.pullRequest {
		bp.RequirePullRequest = true
		bp.RequiredApprovingReviewCount = max(bp.RequiredApprovingReviewCount, s.approvals)
		bp.DismissStaleReviews = bp.DismissStaleReviews || s.dismissStale
		bp.RequireCodeOwnerReviews = bp.RequireCodeOwnerReviews || s.codeOwner
	}

	// Without a classic rule, force pushes and deletions are allowed
	// unless a ruleset blocks them.
	if hadClassic {
		bp.AllowForcePushes = bp.AllowForcePushes && !s.blockForcePush
		bp.AllowDeletions = bp.AllowDeletions && !s.blockDeletion
	} else {
		bp.AllowForcePushes = !s.blockForcePush
		bp.AllowDeletions = !s.blockDeletion
	}

	bp.RequireSignedCommits = bp.RequireSignedCommits || s.signatures
	bp.EnforceAdmins = bp.EnforceAdmins || bindsAdmins
}

// listRuleSummary reads every page of the branch's effective ruleset rules.
// A 404 is treated as "no rules".
func (c *Client) listRuleSummary(ctx context.Context, owner, repo, branch string) (ruleSummary, *gogithub.Response, error) {
	var s ruleSummary
	opts := &gogithub.ListOptions{PerPage: 100}
	for {
		rules, resp, err := c.gh.Repositories.ListRulesForBranch(ctx, owner, repo, branch, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusNotFound {
				return s, resp, nil
			}
			return s, resp, err
		}
		s.add(rules)
		if resp.NextPage == 0 {
			return s, resp, nil
		}
		opts.Page = resp.NextPage
	}
}

// rulesetsBindAdmins reports whether every ruleset in ids has an empty
// bypass list, i.e. repository admins are held to its rules -- the ruleset
// counterpart of classic "enforce admins". The branch-rules endpoint
// doesn't return bypass actors, so each ruleset is fetched. Any failure to
// read one counts as "can't confirm", so it returns false rather than
// claiming admins are bound.
func (c *Client) rulesetsBindAdmins(ctx context.Context, owner, repo string, ids map[int64]struct{}) bool {
	if len(ids) == 0 {
		return false
	}
	for id := range ids {
		rs, _, err := c.gh.Repositories.GetRuleset(ctx, owner, repo, id, true)
		if err != nil || rs == nil || len(rs.BypassActors) > 0 {
			return false
		}
	}
	return true
}

// mergeRulesets adds ruleset rules to the classic result bp. See
// GetBranchProtection.
func (c *Client) mergeRulesets(ctx context.Context, owner, repo string, bp *scm.BranchProtection, hadClassic bool) (*scm.BranchProtection, error) {
	s, resp, err := c.listRuleSummary(ctx, owner, repo, bp.Branch)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			// A classic rule already proves protection exists, so keep
			// that result. Otherwise "no classic rule" can't be read as
			// "unprotected" when rulesets couldn't be checked.
			if hadClassic {
				return bp, nil
			}
			return &scm.BranchProtection{Branch: bp.Branch, Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		return nil, fmt.Errorf("list ruleset rules for %s/%s@%s: %w", owner, repo, bp.Branch, err)
	}
	var binds bool
	if s.protective {
		binds = c.rulesetsBindAdmins(ctx, owner, repo, s.rulesetIDs)
	}
	applyRules(bp, hadClassic, s, binds)
	return bp, nil
}
