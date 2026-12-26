package scm

// Repo is the collection layer's view of a repository.
type Repo struct {
	Name         string
	Archived     bool
	AllowForking bool

	// AllowForkingKnown is false when the provider's repo-list response
	// has no field for this at all (Forgejo's Repository object reports
	// whether a repo IS a fork, but not whether forking it is allowed --
	// see internal/gitea's package doc comment). AllowForking is
	// meaningless when this is false; callers must treat the
	// repo.allow_forking policy check as not applicable rather than
	// evaluating a zero value.
	AllowForkingKnown bool

	// CloneURL is the repo's HTTPS clone URL, used by internal/secrets and
	// internal/pipelines to clone the repo locally. Never carries a
	// credential -- auth happens separately via GIT_ASKPASS, not an
	// embedded URL token.
	CloneURL string

	// Status strings as the provider reports them (typically "enabled" or
	// "disabled" for GitHub, always empty for a provider with no such
	// feature), not pre-interpreted -- see CLAUDE.md's "Architecture"
	// section: no policy logic in this layer.
	SecretScanningStatus               string
	SecretScanningPushProtectionStatus string
	CodeScanningStatus                 string
	DependabotSecurityUpdatesStatus    string

	// CodeScanningUnknownReason / DependabotSecurityUpdatesUnknownReason
	// are non-empty when that one feature's status couldn't be determined
	// (e.g. a 403 from the dedicated endpoint) even though the rest of
	// the repo was read fine. The matching Status field is meaningless
	// then; callers must report that check as unknown, not disabled.
	CodeScanningUnknownReason              string
	DependabotSecurityUpdatesUnknownReason string

	// SecurityFeaturesKnown is false when the provider has no built-in
	// equivalent of GitHub's secret scanning / code scanning / Dependabot
	// security updates at all (Forgejo has none of these as of this
	// writing) -- see internal/gitea's package doc comment. The four
	// Status fields above are meaningless when this is false; callers
	// must treat every security_features.* policy check as not
	// applicable rather than evaluating an empty status as "disabled".
	SecurityFeaturesKnown bool

	// SecurityFeaturesUnknown is true when the provider's API does carry
	// the security-feature statuses (SecurityFeaturesKnown=true) but this
	// particular run couldn't see them -- e.g. an anonymous no-token run:
	// GitHub only includes security_and_analysis in the repo object for
	// viewers with admin access, even on public repos, so anonymously the
	// field comes back absent and an empty status must NOT be evaluated as
	// "disabled". Distinct from SecurityFeaturesKnown=false, which means
	// the provider has no such fields at all. The four Status fields above
	// are meaningless when this is true; callers must report every
	// security_features.* check as unknown, not not_applicable or a
	// pass/fail on the empty value.
	SecurityFeaturesUnknown       bool
	SecurityFeaturesUnknownReason string
}

// BranchList is the collection layer's view of a repository's branches.
//
// Unknown is true on a 403 (e.g. missing the "Contents" read permission) --
// see CLAUDE.md's "Auth" section. Without a branch list there is no way to
// know which branches match a policy's patterns, so callers should record
// this as a single repo-level "unknown" finding rather than aborting the
// whole run.
type BranchList struct {
	Names         []string
	Unknown       bool
	UnknownReason string
}

// BranchProtection is the collection layer's view of one branch's
// protection settings.
//
// Unknown is true on a 403 -- see CLAUDE.md's "Auth" section. A 403 here is
// NOT always insufficient token scope: GitHub also returns 403 for branch
// protection on a private repo when the org/repo's plan doesn't include it
// (no token permission fixes that). UnknownReason carries the provider's
// actual explanation so a Finding's detail reflects the real cause instead
// of guessing. A 404 (no protection configured on this branch) is a
// genuinely verified result and comes back as Protected=false, not
// Unknown: those two cases must not collapse together any more than
// "unknown" and "fail" may.
type BranchProtection struct {
	Branch                       string `json:"branch"`
	Protected                    bool   `json:"protected"`
	RequirePullRequest           bool   `json:"require_pull_request"`
	RequiredApprovingReviewCount int    `json:"required_approving_review_count"`
	DismissStaleReviews          bool   `json:"dismiss_stale_reviews"`
	RequireCodeOwnerReviews      bool   `json:"require_code_owner_reviews"`
	EnforceAdmins                bool   `json:"enforce_admins"`
	AllowForcePushes             bool   `json:"allow_force_pushes"`
	AllowDeletions               bool   `json:"allow_deletions"`
	RequireSignedCommits         bool   `json:"require_signed_commits"`
	Unknown                      bool   `json:"unknown"`
	UnknownReason                string `json:"unknown_reason,omitempty"`

	// UnsupportedChecks lists branch_protection.* policy check suffixes
	// (e.g. "require_code_owner_reviews", "allow_force_pushes",
	// "allow_deletions") that this provider's branch protection API has
	// no field for at all, as opposed to a field this token couldn't
	// read. Forgejo's branch protection model, for example, has no
	// CODEOWNERS-driven review requirement and no separate force-push/
	// deletion toggles distinct from its general push-whitelist -- see
	// internal/gitea's package doc comment. Nil/empty for a provider
	// (GitHub) whose API covers every field on this struct. The
	// corresponding field above is meaningless for any check named here;
	// callers must report it as not applicable, not evaluate its zero
	// value.
	UnsupportedChecks []string `json:"unsupported_checks,omitempty"`
}

// CodeownersCheck is the collection layer's view of whether a repo has a
// CODEOWNERS file. Unknown is true only on a 403; Exists=false after
// checking every location the provider recognizes is a genuinely verified
// result, not Unknown.
type CodeownersCheck struct {
	Exists        bool
	Unknown       bool
	UnknownReason string
}
