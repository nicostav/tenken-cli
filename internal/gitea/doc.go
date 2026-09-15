// Package gitea implements scm.Client against the Gitea/Forgejo REST API
// (v1). It holds no policy logic and does no output formatting -- see
// CLAUDE.md's "Architecture" section.
//
// One implementation covers both Gitea and Forgejo: Forgejo is a fork of
// Gitea that has, to date, kept its REST API compatible with Gitea's --
// every endpoint and field this package relies on was verified against
// Forgejo's own published API schema (a live instance's /swagger.v1.json),
// not against Gitea's. Re-verify against a real instance's swagger.v1.json
// before relying on a Gitea-only version if the two APIs ever diverge.
//
// This talks to the REST API directly via net/http rather than through
// code.gitea.io/sdk/gitea. That's a deliberate choice, not an oversight:
// pulling in that dependency was blocked when go.sum verification caught a
// checksum mismatch on an unrelated transitive dependency while resolving
// it (see the module-fetch path used in the session that introduced this
// package). Going through net/http directly also means only the exact
// fields this tool needs are decoded, rather than trusting an SDK's
// version compatibility across both Gitea and Forgejo.
//
// # What Forgejo's API cannot answer at all
//
// Several GitHub concepts this tool checks have no Forgejo equivalent
// whatsoever, confirmed against the schema referenced above rather than
// assumed:
//
//   - Deployment environments: no "Environment" definition and no
//     /environments path exist anywhere in the API.
//   - Org-wide Actions permissions ("allowed_actions"): Actions is
//     enabled/disabled per repo; there is no org-level policy object.
//   - Default Actions workflow token permissions: no such per-repo or
//     per-org setting is exposed.
//   - Org-level default repository permission and two-factor-enforcement:
//     the Organization object has neither field. Permissions are granted
//     per-team/per-repo; 2FA enforcement (where it exists) is an
//     instance-wide admin setting, not an org policy.
//   - Org-level outside-collaborator count: collaborators are a per-repo
//     concept with no aggregate org-wide endpoint.
//   - Token expiration: the AccessToken object has no expiration field,
//     and there is no endpoint to introspect the specific token in use.
//   - Whether forking a repo is allowed, and built-in secret/code
//     scanning or Dependabot-equivalent status: the Repository object
//     reports whether a repo itself IS a fork (via "fork"), but not
//     whether others may fork it, and has no security-feature-status
//     fields at all.
//
// Every method below that hits one of these gaps returns NotApplicable
// (or, for the two Repo fields, leaves *Known false) rather than a
// zero-valued Unknown or false -- see scm's package doc comment. Each
// still makes a real API call first, when practical, so a token or org
// name that's actually invalid still surfaces as Unknown/an error instead
// of being silently masked as "not applicable".
//
// # Where the two APIs' shapes genuinely differ, not just feature gaps
//
// Branch protection is the one *implemented* check where Forgejo's model
// doesn't line up field-for-field with GitHub's, rather than simply
// lacking the feature -- see branches.go's unsupportedBranchProtectionChecks
// and the comments on each field mapping in GetBranchProtection.
package gitea
