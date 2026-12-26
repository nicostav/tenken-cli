# Providers, tokens & anonymous scanning

## Providers

GitHub, Gitea, and Forgejo are supported (one implementation covers both
Gitea and Forgejo, which keep a compatible REST API). The provider is
inferred from the target URL's host: `github.com` means GitHub, anything else
is assumed to be Gitea/Forgejo. Pass `--provider github` or
`--provider gitea` to override that inference — needed if you ever point
this at a self-hosted host that *isn't* Gitea/Forgejo (this tool has no
GitHub Enterprise Server support today, for instance). Right after
building the client, a real API call confirms the inferred/overridden
provider actually matches the host, so a wrong guess fails immediately
with a clear message instead of a confusing error deep into the audit.

Gitea/Forgejo's API has no equivalent at all for several GitHub-specific
concepts this tool checks: deployment environments, org-wide Actions
permissions, default Actions workflow token permissions, org-level default
repository permission and two-factor enforcement, org-wide outside-
collaborator counts, whether forking a repo is allowed, and built-in
secret/code scanning or Dependabot-equivalent status. Every affected
policy check reports `not_applicable` for that provider — a third,
explicit outcome alongside `pass`/`fail`/`unknown`, since "this provider
has no such setting" is a different fact from either "couldn't verify" or
a real compliance result, and none of the three should ever collapse into
another. Branch protection is checked on both providers, but a few of its
sub-checks (`require_code_owner_reviews`, `allow_force_pushes`,
`allow_deletions`) are `not_applicable` on Gitea/Forgejo too, whose branch
protection model has no matching fields; see `internal/gitea`'s package
doc comment for the full mapping and reasoning.

On GitHub, branch protection means classic branch protection rules **and**
repository rulesets (repo- and org-level, active enforcement only) that
target the branch. They apply together, so each setting takes the strictest
value of the two. `enforce_admins` counts a ruleset as binding admins only
when it has no bypass actors. A branch protected only by a ruleset reports
as protected.

## Public repo scanning without a token

A single **public** repository can be scanned without any token at all:

```console
tenken-cli --repo-url https://github.com/my-org/my-repo --policy policy.yaml --anonymous
```

(Interactively, choosing "a single repository" as the target adds a
"authenticate with a token?" question where "no" means the same thing.)
The `--anonymous` flag uses no credential at all — not even a
`GITHUB_TOKEN`/`GITEA_TOKEN` env var — and the run talks to the API
unauthenticated and clones the repo without credentials, both of which
work for public repos.

What that can and can't see:

- **Still checked for real:** branch listing, CODEOWNERS presence, basic
  repo metadata (archived, allow_forking), and both clone-based scans
  (secret scanning, pipeline scanning) — all public on a public repo.
- **Reported `unknown`** (never silently passed or failed): branch
  protection, default workflow permissions, environments, secret/variable
  names, security-feature statuses, and — on GitHub — the org-level
  fields, since those endpoints require admin access even on public repos.
  Anonymously GitHub answers many of them with 404, which for an
  authenticated caller means "verified: not configured"; the tool
  deliberately does not read it that way without a token.
- **Skipped entirely:** all org-level checks — a single-repo run has no
  org, so the report's `org` section is omitted rather than filled with
  unknowns.

Two practical caveats for anonymous runs: GitHub's unauthenticated API
rate limit is 60 requests/hour per IP (a warning is printed), and a
private repo simply fails the run at the initial repo lookup (providers
report "not public" as 404).

The JSON report records the mode in `run_metadata`: `target: "repo"`,
`repo: <name>`, and `authenticated: false`.

## Required PAT permissions

**GitHub.** Use a fine-grained PAT scoped to the organization being
audited, with:

| Scope | Permission | Access | Used for |
|---|---|---|---|
| Repository | Administration | Read | Branch protection, default workflow permissions, Dependabot security updates status |
| Repository | Contents | Read | Branch listing, CODEOWNERS check, clone-based scanning |
| Repository | Code scanning alerts | Read | CodeQL / code scanning status |
| Repository | Metadata | Read | Repo listing (included automatically on every fine-grained PAT) |
| Repository | Actions | Read | Environment listing |
| Repository | Secrets | Read | Secret name checks |
| Repository | Variables | Read | Variable name checks |
| Organization | Administration | Read | Org Actions permissions, org settings (default repo permission, 2FA requirement) |
| Organization | Members | Read | Outside collaborator count |
| Organization | Self-hosted runners | Read | Runner ephemeral check |

A missing permission surfaces as `unknown` on the affected checks rather
than a silent pass or failure. Clone-based scanning (secret scanning,
pipeline scanning) needs no scope beyond `Repository: Contents: Read`
already listed above.

**Gitea/Forgejo.** Use an access token with read access to the
organization and its repositories (Settings → Applications →
Generate New Token, or the equivalent org/repo-scoped token). There's no
separate admin-only tier of checks the way GitHub's fine-grained PAT
scopes above split out — a token that can read the org and its repos
covers every check this tool runs against Gitea/Forgejo. A 403 on a
specific repo or org still surfaces as `unknown` rather than a silent
pass/failure, same as GitHub.

Unless `--anonymous` is passed, the token is prompted for interactively
(masked input) — `GITHUB_TOKEN`/`GITEA_TOKEN` env vars are non-interactive
fallbacks, matched to the inferred/overridden provider. If the token has
no expiration set on GitHub, you get a warning — not a hard stop, since
expiration is a property of the token itself and can't be enforced by the
tool. Gitea and Forgejo access tokens have no expiration concept the API
exposes at all, so that check is a one-time note instead. The token is
never written to disk, logged, or included in error messages.
