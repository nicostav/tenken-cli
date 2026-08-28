# tenken-cli

A CLI tool for auditing GitHub organization and repository settings
relevant to CI/CD security reviews: branch protection, Actions
permissions, workflow token permissions, environment protection rules,
security features (secret scanning, code scanning, Dependabot), runner
config, and more. Findings are evaluated against a per-engagement YAML
policy file, so thresholds can change per customer without a rebuild.

## Usage

Run with no arguments for an interactive menu (org, policy file, GitHub
token):

```
tenken-cli
```

Or pass flags directly:

```
tenken-cli --org my-org --policy policy.yaml
```

You'll be prompted for a GitHub personal access token (masked input). A
fine-grained PAT with admin-level read access is needed for full coverage;
without it, affected checks are reported as `unknown` rather than silently
passing or failing. `GITHUB_TOKEN` can be set instead of the prompt.

A colored summary prints to the terminal. At the end you're asked whether
to save the full JSON report, written to the working directory as
`tenken-<org>-<timestamp>.json`.

## Policy configuration

Copy `policy.example.yaml` per engagement and edit the thresholds:

```
cp policy.example.yaml customer-a.yaml
tenken-cli --org customer-a --policy customer-a.yaml
```

Each key is commented with which checklist item it maps to and whether
it's implemented.

## Building locally

Everything runs in Docker — no local Go toolchain needed.

```
make build          # compile ./bin/tenken-cli
make run ARGS="--org my-org --policy policy.yaml"
make test           # go test ./...
make lint           # golangci-lint
make fmt            # gofmt
make debug          # headless Delve on :2345
```

Run `make help` for the full list.

## License

MIT — see [LICENSE](LICENSE).
