# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

Add entries under **Unreleased** as part of each user-visible change. To
release, rename it to `## [X.Y.Z] - YYYY-MM-DD`, add a fresh empty
Unreleased section above it, and tag `vX.Y.Z`. The release workflow publishes
that section as the GitHub release notes and fails if it is missing.

## [Unreleased]

## [0.6.0] - 2026-12-26

### Added

- GitHub branch protection checks now include repository rulesets (repo- and
  org-level) alongside classic branch protection rules. Branches protected only
  by a ruleset are no longer reported as unprotected.
- `make deps` fills the Go module cache; `make build`, `make test` and
  `make lint` run it first, so a fresh checkout builds offline.

### Changed

- The README now includes the required token permissions.
- CI and releases run on GitHub Actions instead of Woodpecker.
- Release notes are taken from this changelog.
- Updated dependencies, including poutine 1.1.7 and go-git 6.0.0-beta.2.

### Fixed

- `security_features.require_code_scanning` recognizes CodeQL default setup and
  workflow-based code scanning, not just Advanced Security.
- `security_features.require_dependabot_security_updates` reads the repository's
  automated security fixes setting, and reports `unknown` instead of `fail`
  when it can't be read.
