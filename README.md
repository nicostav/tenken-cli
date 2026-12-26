# tenken-cli

Audits GitHub, Gitea, and Forgejo organizations and repositories for CI/CD
security reviews: branch protection (classic rules and rulesets), Actions
token permissions, deployment environments, secret inventories, code
scanning, and more. Checks run against a per-engagement YAML policy file, and
every check reports an explicit outcome.

![Interactive demo](assets/demo.gif)

## Install

Download a binary from the [releases page](https://github.com/nicostav/tenken-cli/releases)
(Linux, macOS, Windows × amd64/arm64), or build from source. The build runs
in Docker, so no local Go toolchain is needed:

```console
git clone https://github.com/nicostav/tenken-cli.git
cd tenken-cli
make build   # writes ./bin/tenken-cli
```

## Usage

Run with no arguments for the interactive menu shown above, or pass flags:

```console
cp example-policy.yml my-org.yaml   # then edit the thresholds
tenken-cli --org-url https://github.com/my-org --policy my-org.yaml
```

You're prompted for a token (masked input). `GITHUB_TOKEN` or `GITEA_TOKEN`
work as non-interactive fallbacks. At the end of a run you can save the full
JSON report as `tenken-<org>-<timestamp>.json`.

A single public repository can be audited without a token:

```console
tenken-cli --repo-url https://github.com/my-org/my-repo --policy my-org.yaml --anonymous
```

## Token permissions

**GitHub.** Create a fine-grained personal access token for the organization
you audit, with these read-only permissions:

| Scope | Permission | Used for |
|---|---|---|
| Repository | Administration | Branch protection and rulesets, default workflow permissions, Dependabot security updates |
| Repository | Contents | Branch listing, CODEOWNERS, clone-based scanning |
| Repository | Code scanning alerts | CodeQL / code scanning status |
| Repository | Metadata | Repo listing (always included) |
| Repository | Actions | Environments |
| Repository | Secrets | Secret names |
| Repository | Variables | Variable names |
| Organization | Administration | Org Actions permissions, default repo permission, 2FA requirement |
| Organization | Members | Outside collaborator count |
| Organization | Self-hosted runners | Runner ephemeral check |

**Gitea / Forgejo.** A token with read access to the organization and its
repositories covers every check.

A missing permission makes the affected checks `unknown`, never a silent pass
or fail. The token is never written to disk or logged. Details, including what
an anonymous run can see: [Providers & tokens](docs/providers.md).

## Reading the results

Each check reports one of four outcomes:

| Outcome | Meaning |
|---|---|
| `pass` / `fail` | The setting was read and compared with the policy |
| `unknown` | It couldn't be verified, e.g. a missing token permission |
| `not_applicable` | The provider has no such setting, e.g. environments on Gitea |

`unknown` and `not_applicable` are never folded into a pass or a fail. See
[Output & report format](docs/output.md).

## Documentation

- [Policy configuration](docs/policy.md): all thresholds live in the YAML policy file
- [Providers & tokens](docs/providers.md): GitHub vs Gitea/Forgejo, anonymous scanning
- [Clone-based scanning](docs/scanning.md): secret and pipeline scanning of repo contents
- [Output & report format](docs/output.md): terminal summary and JSON report
- [Development](docs/development.md): build, test, lint, release, regenerating the demo GIF

## License

MIT, see [LICENSE](LICENSE). Third-party licenses are in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
