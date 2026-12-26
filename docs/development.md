# Development

Everything runs in Docker — no local Go toolchain, and no build artifacts
left on the host beyond a binary you explicitly ask for:

```console
make deps           # fill the Go module cache (build/test/lint run this first)
make build          # compile ./bin/tenken-cli
make run ARGS="--org-url https://github.com/my-org --policy policy.yaml"
make test           # go test ./...
make lint           # golangci-lint
make fmt            # gofmt
make tidy           # go mod tidy
make debug          # headless Delve on :2345
make licenses       # regenerate THIRD_PARTY_LICENSES.md
make clean          # remove ./bin/tenken-cli from the host
make clean-volumes  # delete the Docker-side Go build/module caches
make clean-image    # remove the local dev/debug image
```

Run `make help` for the full list with descriptions.

## Regenerating the README demo GIF

`assets/demo.gif` is rendered from `assets/demo.tape` with
[VHS](https://github.com/charmbracelet/vhs) — never captured by hand, so the
preview always shows the app as it actually runs. From the repo root, after
`make build` (the tape runs `./bin/tenken-cli` and needs `example-policy.yml`
in the working directory):

```console
vhs assets/demo.tape
```

The tape drives an anonymous scan of a public repo, so it needs network
access to `api.github.com` and stays within GitHub's 60-requests/hour
unauthenticated rate limit. Rerun it whenever the menu flow or summary
output changes.

## Releases

CI (GitHub Actions) runs gofmt, golangci-lint, and `go test ./...` on every push
and PR — see `.github/workflows/ci.yml`. Tagging `v*` triggers
`.github/workflows/release.yml`, which re-runs those checks and publishes
cross-compiled binaries as a release on
[GitHub](https://github.com/nicostav/tenken-cli/releases) via
goreleaser (`.goreleaser.yaml`). `THIRD_PARTY_LICENSES.md` must be current
before tagging — regenerate it with `make licenses`.

Release notes come from `CHANGELOG.md`. Every user-visible change adds an
entry under `## [Unreleased]`. To release `vX.Y.Z`, rename that heading to
`## [X.Y.Z] - YYYY-MM-DD`, add a new empty Unreleased section above it,
commit, then tag. The workflow publishes that section as the release body
(`scripts/release-notes.sh`) and fails before publishing if it is missing or
empty.
