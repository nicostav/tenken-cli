# CLAUDE.md

Guidance for Claude Code (or any Claude instance) working in this repository.

## Project overview

`tenken-cli` is a CLI tool for auditing GitHub organization and repository
settings relevant to CI/CD security reviews (branch protection, Actions
permissions, workflow token permissions, environment protection rules,
secret inventories, webhook config, Dependabot status). It is used across
multiple customer engagements by multiple team members, but maintained
solely by the project owner — optimize for low maintenance burden and
clear failure modes over feature breadth.

**Module path**: `git.disroot.org/nicostav/tenken-cli`

**Release pipeline: Woodpecker CI**
This repo uses Woodpecker CI (self-hosted, paired with the Gitea/Forgejo
instance at `git.disroot.org`) for the release pipeline — not GitHub
Actions. See the "Release pipeline" section below, which reflects this.

## Assumptions in this file that have not been explicitly confirmed

The items below were filled in with reasonable defaults, not direct
confirmation. Treat them as correct until told otherwise, but flag to the
user if a task seems to conflict with one of them:

- **Auth fallback**: `GITHUB_TOKEN` env var is supported as a fallback to
  the interactive prompt (e.g., for future CI use), even though this
  wasn't explicitly confirmed — only "interactive prompt" was. If a task
  implies auth should be interactive-only with no env var path, ask before
  removing the fallback, since it's a design decision, not a typo fix.
- **Output format**: JSON only. CSV was discussed earlier in scoping but
  not confirmed in the final answer. If a task references CSV output,
  confirm whether it should be added rather than assuming it was implied.

## Architecture

Three-layer separation — this is a hard requirement, not a style
preference, because customers will need different policy thresholds over
time and the person maintaining this is one person who needs to change
policy without touching API logic:

1. **Collection layer** (`internal/github/`): wraps `google/go-github` calls
   against the REST API — org settings, branch protection, Actions
   permissions, workflow default permissions, environments, secrets
   (names only, never values), webhooks, Dependabot status. Returns plain
   Go structs. No policy logic here. No output formatting here.
2. **Policy layer** (`internal/policy/`): loads a per-engagement YAML
   config, evaluates collected structs against it, returns a list of
   findings/violations per repo. No API calls here. No output formatting
   here.
3. **Output layer** (`internal/report/`): takes collected data + findings,
   writes JSON. No API calls, no policy logic here.

`cmd/tenken-cli/main.go` wires the three together and handles CLI flags/auth
prompt only — keep it thin.

**Secret scanning** (`internal/secrets/`) is a second collection-layer
source alongside `internal/github/`, feeding the same policy/report
layers under the same contract (plain structs out, no policy logic, no
output formatting) — except it collects by cloning a repo locally and
scanning its commit history with betterleaks
(`github.com/betterleaks/betterleaks`) instead of calling the GitHub
REST API. gitleaks, betterleaks' predecessor, was declared
feature-complete by its maintainer (security patches only from here);
active detection-rule development moved to betterleaks, built by the
same team — hence building on betterleaks rather than gitleaks. It's
opt-in per engagement via `policy.SecretScanningPolicy` (`mode: all |
marked | none`, defaulting to `none`), since cloning every repo in an org
is far more expensive than the API-only checks. Requires `git` on PATH,
checked at startup before anything else runs whenever it's enabled.
Clones live in a temporary, owner-only-permission directory outside the
project tree (`internal/secrets.Workspace`), removed as each repo's scan
finishes and swept for orphans left by a crashed prior run at the start
of the next one — see that package's doc comments for the full lifecycle,
including how a SIGINT/SIGTERM mid-scan still cleans up via context
cancellation rather than leaving a clone behind.

## Auth

Interactive prompt (masked stdin) is the primary auth path — the tool asks
for a PAT at runtime rather than reading it from a persistent config file
or requiring it be exported into shell env ahead of time. This matches the
team's practice of using short-lived fine-grained PATs deleted after each
audit. See "Assumptions" above regarding `GITHUB_TOKEN` fallback.

The tool should:
- Never write the token to disk, log it, or include it in error messages.
- Warn (not block) if a provided token has no expiration set — this can't
  be enforced by the tool since expiration is a property of the token
  itself, but a warning nudges toward the discipline the team has adopted.
- Require **admin-level read** scopes for full coverage (branch protection
  and org Actions policy both 403 without it). On a 403, record the check
  as `"unknown"` in output — never silently coerce a 403 into `false`/
  "compliant" or into a checked failing state. This distinction is safety-
  critical for audit accuracy: "couldn't verify" and "verified non-
  compliant" must never collapse into the same reported value.

## Policy configuration

Per-engagement policy lives in a YAML file passed via CLI flag (e.g.,
`--policy customer-a.yaml`), not hardcoded. This is what lets policy
thresholds vary per customer without a rebuild. Structure mirrors the
`POLICY` dict from the original prototype — reviewer counts, force-push/
deletion rules, workflow default-permission requirements, Dependabot
requirement, etc. When adding a new checkable setting to the collection
layer, always add a corresponding policy key rather than hardcoding a
threshold in the policy evaluation function.

## Output

JSON report per run, containing: run metadata (timestamp, org, policy file
used), org-level settings, and a per-repo array with both raw collected
values and evaluated findings. Every field that could be `"unknown"` due to
insufficient token scope must be represented explicitly as such — do not
omit the field or default it to a boolean.

## Testing

Table-driven tests (`testing` package, standard Go convention) for the
policy-evaluation layer, using fixed input structs — no live GitHub API
calls in tests, and no mocked HTTP fixtures for now (kept deliberately
simple per current project stage; revisit if the collection layer grows
complex enough that untested API-parsing bugs become a recurring problem).
Prioritize test coverage on the policy layer over the collection layer,
since policy logic is where a wrong result silently misleads an audit,
whereas collection-layer bugs tend to surface as errors/crashes rather
than incorrect-but-plausible output.

## Lint/format

`gofmt` and `golangci-lint` (standard config) run clean before any commit.
No exceptions checked in without a `//nolint` comment explaining why.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) for every
commit: `<type>[optional scope]: <description>`, e.g. `feat(policy): add
required-signatures check`, `fix(github): handle 403 on branch protection
as unknown`, `docs: update README auth section`. Common types: `feat`,
`fix`, `docs`, `refactor`, `test`, `chore`, `ci`. Use `!` after the type/
scope (e.g. `feat!:`) or a `BREAKING CHANGE:` footer for breaking changes —
this matters once the goreleaser pipeline is in place, since breaking-
change markers can drive changelog generation and versioning decisions.

## Local development and debug builds

No VS Code / Dev Containers in use — this is plain Docker, not an
editor-integrated devcontainer setup. Requirement: **zero build artifacts
on the host** except the final compiled binary, which is deliberately
copied out when wanted.

- Source is bind-mounted into the container (`-v $(pwd):/src -w /src`) —
  this is the existing working tree, not a build artifact, and stays
  exactly as-is.
- Go's build cache and module cache are kept in **named Docker volumes**
  (`-v tenken-gocache:/root/.cache/go-build -v tenken-gomod:/root/go/pkg/mod`),
  not bind-mounted to any path inside the project directory. This keeps
  builds fast across runs without ever writing cache files into the repo
  or elsewhere on the visible host filesystem.
  - Precision note, not just a formality: on macOS/Windows (Docker
    Desktop), named volumes live inside Docker's internal VM — not on the
    host filesystem at all. On Linux, they live under
    `/var/lib/docker/volumes`, technically on-disk but outside the project
    tree and invisible to normal (non-Docker) tooling. If "no artifacts on
    host" needs to hold in the stricter Linux sense too, say so — the
    volumes can be deleted (`docker volume rm`) as part of a clean step,
    but they are not literally artifact-free on Linux the way they are on
    Mac/Windows.
- The compiled binary is written inside the container
  (e.g. `/src/bin/tenken-cli` on the bind-mounted source) only when
  explicitly requested — a normal `go build` run for iterating on code
  does not need to produce a binary outside the container at all
  (`go run ./cmd/tenken-cli` inside the container is enough for most
  dev/debug cycles). When a binary is actually wanted on the host, copy it
  out deliberately (bind-mount output path, or `docker cp`) rather than
  defaulting every build to leave one behind.
- Debugging: run `dlv` (Delve) headless inside the container
  (`dlv debug --headless --listen=:2345 --api-version=2`), expose the port
  (`-p 2345:2345`), and attach from whatever debugger client is available
  outside VS Code (GoLand/JetBrains remote debug config, or a CLI `dlv
  connect` session). This gives real breakpoints/stepping without a local
  Go install, consistent with the "no host artifacts" constraint.
- A `Dockerfile.dev` (repo root) builds a local dev/debug image with the
  Go toolchain and Delve pre-installed, so `make debug` doesn't reinstall
  Delve on every invocation. `make dev-image` builds/rebuilds it; the
  `build`/`run`/`debug`/`test`/`fmt`/`tidy`/`licenses` Makefile targets
  depend on it automatically. Bump the pinned Delve version and/or `GO_VERSION` build
  arg deliberately (see comments in the file) rather than switching either
  to a floating "latest" tag, to keep dev builds reproducible.
- A `Makefile` (repo root) wraps all of the above as `make build`, `make
  run ARGS="..."`, `make debug`, `make test`, `make lint`, `make fmt`,
  `make tidy`, `make clean`, `make clean-volumes`, `make clean-image` —
  this is the canonical entrypoint. Use these targets rather than
  reconstructing `docker run`/`docker build` invocations from memory, and
  rather than falling back to a bare `go build`/`go run`/`go test` on the
  host if a container command fails for some reason — a missing/failing
  container step should be debugged as a Docker problem, not worked
  around by using a local Go toolchain.

## Release pipeline

Two Woodpecker pipeline files under `.woodpecker/`, each with its own
trigger — not one file with `when:` filters per step, to keep each
pipeline's purpose legible at a glance:

- **`.woodpecker/ci.yml`** — runs on every `push` and `pull_request`, any
  branch: `gofmt -l .`, `golangci-lint run ./...`, `go test ./...`. This
  is fast feedback, not the merge gate itself — the actual "must pass
  before merge" enforcement is a Forgejo branch protection rule on `main`
  (**Settings → Branches**, configured in the Forgejo UI, not in this
  repo) requiring a PR and requiring these checks to pass. Woodpecker
  posts commit statuses back to Forgejo the same way GitHub Actions posts
  to GitHub, which is what makes them selectable as required checks —
  but that selection only becomes possible after the pipeline has run at
  least once.
- **`.woodpecker/release.yml`** — runs only on a tag push matching `v*`.
  Re-runs lint/test as a gate (never publish an unlinted/untested build,
  even if CI already passed on this commit before it was tagged), then
  runs `goreleaser release --clean` (config: `.goreleaser.yaml`, repo
  root), which cross-compiles linux/darwin/windows × amd64/arm64,
  generates checksums, and publishes directly to a Forgejo release via
  goreleaser's native Gitea-release support — no separate Woodpecker
  "attach release asset" plugin needed, since goreleaser calls the
  Forgejo API itself. Version is injected via
  `-ldflags -X main.version={{.Version}}`, which is what
  `cmd/tenken-cli/banner.go`'s `version` var was scaffolded for.

Requires a Woodpecker secret named `gitea_token`: a fine-grained PAT
scoped to this repo with `Repository: Contents: Write`, used only by the
release pipeline to create the release and upload assets. Register it in
the Woodpecker repo settings — never commit it, and it's intentionally
separate from any audit-time GitHub PAT the tool itself prompts for.

`ci.yml` intentionally mirrors the Makefile's existing image choices
(`golang:1.25`, `golangci/golangci-lint:latest`) so local `make lint`/
`make test` and CI don't drift apart. `release.yml`'s `goreleaser` image
is pinned to an exact version instead, for the same reproducibility
reason `Dockerfile.dev` pins Go and Delve versions above — it's the step
that publishes real artifacts, so bump it deliberately and verify against
https://github.com/goreleaser/goreleaser/releases before changing.

`.goreleaser.yaml`'s archive `files` list is explicit (`LICENSE*`,
`README*`, `CHANGELOG*`, `THIRD_PARTY_LICENSES.md`) rather than left at
goreleaser's defaults, because setting `files` at all replaces those
defaults instead of extending them — omitting the re-listed defaults
would silently drop `LICENSE`/`README` from every release archive.
`THIRD_PARTY_LICENSES.md` (repo root, regenerated via `make licenses`
from every package reachable from the actual `cmd/tenken-cli` build using
`google/go-licenses`) must be committed and current before tagging —
goreleaser bundles whatever's on disk, it doesn't regenerate it.

## What NOT to do

- Do not add a centralized/hosted execution mode (e.g., a shared service
  holding tokens for multiple customers). This was explicitly rejected —
  the tool must run locally per engagement with a short-lived, per-
  customer credential.
- Do not persist tokens to disk or config files.
- Do not silently treat a 403 (insufficient scope) as equivalent to a
  passing or failing policy check.
- Do not hardcode policy thresholds in Go source — they belong in the
  YAML config.
- Do not default local dev builds to leaving a compiled binary or build
  cache on the host — use the `Makefile` targets (`make build`, `make
  run`, etc.), which build/run inside the Docker container per the
  "Local development and debug builds" section. Do not install a local Go
  toolchain to work around a container issue — fix the container/Makefile
  invocation instead.
