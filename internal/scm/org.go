package scm

// OrgSettings is the collection layer's view of org-wide member/repo
// permission settings.
type OrgSettings struct {
	DefaultRepositoryPermission string
	TwoFactorRequirementEnabled bool
	Unknown                     bool
	UnknownReason               string

	// NotApplicable is true when the provider has no org-level default
	// repository permission or two-factor-enforcement setting at all
	// (Forgejo has neither -- both are per-team/per-repo, or -- for 2FA --
	// an instance-wide admin setting, not an org policy toggle; see
	// internal/gitea's package doc comment). DefaultRepositoryPermission
	// and TwoFactorRequirementEnabled are meaningless when this is true.
	NotApplicable       bool
	NotApplicableReason string
}

// OutsideCollaborators is the collection layer's view of an org's outside
// collaborator count.
type OutsideCollaborators struct {
	Count         int
	Unknown       bool
	UnknownReason string

	// NotApplicable is true when the provider has no single org-level
	// "outside collaborators" concept to query -- Forgejo's collaborator
	// model is per-repo, with no aggregate org-wide endpoint (see
	// internal/gitea's package doc comment); computing an equivalent
	// would mean listing every repo's collaborators and cross-referencing
	// org membership, which this collection layer does not do. Count is
	// meaningless when this is true.
	NotApplicable       bool
	NotApplicableReason string
}

// OrgActionsPermissions is the collection layer's view of an organization's
// Actions permissions policy.
//
// Unknown is true when the API returned 403 -- usually because the token
// lacks the admin-level read scope this check requires, but a provider can
// also 403 for plan/feature-gating reasons unrelated to token scope.
// UnknownReason carries the provider's actual explanation so callers don't
// have to guess. Callers must preserve the Unknown distinction rather than
// collapsing it into a compliant/non-compliant finding -- see CLAUDE.md's
// "Auth" section.
type OrgActionsPermissions struct {
	EnabledRepositories string `json:"enabled_repositories,omitempty"` // "all", "none", "selected"
	AllowedActions      string `json:"allowed_actions,omitempty"`      // "all", "local_only", "selected"
	Unknown             bool   `json:"unknown"`
	UnknownReason       string `json:"unknown_reason,omitempty"`

	// NotApplicable is true when the provider has no org-wide Actions
	// permissions policy at all (Forgejo has none -- Actions is enabled/
	// disabled per repo, with no org-level "allowed_actions" equivalent;
	// see internal/gitea's package doc comment). EnabledRepositories and
	// AllowedActions are meaningless when this is true.
	NotApplicable       bool   `json:"not_applicable,omitempty"`
	NotApplicableReason string `json:"not_applicable_reason,omitempty"`
}
