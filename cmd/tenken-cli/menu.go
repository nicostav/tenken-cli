package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/huh"

	"git.disroot.org/nicostav/tenken-cli/internal/policy"
)

// maxRepoPickerHeight caps the secret/pipeline-scanning repo pickers'
// visible option list so a large org doesn't blow past a normal terminal
// height -- huh scrolls within whatever height it's given, and Filterable
// lets the operator narrow the list by typing instead of scrolling.
const maxRepoPickerHeight = 12

// commonNoisyRule is offered as its own toggle in the secret-scanning menu,
// separate from the freeform "other rule IDs" field: betterleaks'
// generic-password rule matches any "password = ..."-shaped assignment or
// login(...) call, which makes it by far the most common source of
// false-positive noise in practice -- it has no narrower replacement in
// betterleaks' ruleset (it's the only rule for hardcoded password
// literals), so the only way to cut that noise without hand-editing YAML
// is to make excluding it a first-class option here.
const commonNoisyRule = "generic-password"

// policyManualOption is the sentinel value for "let me type a path" in the
// policy file select menu.
const policyManualOption = "__manual__"

// Three huh.Select quirks (v1.0.0, field_select.go) that every Select in
// this menu is built to avoid together, so its whole option list stays
// visible and only the cursor moves:
//
//  1. Options() always calls selectOption(), which ends with
//     `viewport.YOffset = s.selected` -- unconditionally, with no check
//     for whether the full list would already fit. So the very moment
//     Options() runs, if the field's current value matches anything but
//     the first-listed option, everything before it is cut from the
//     viewport from that point on. The only way to avoid this is to make
//     sure the current value's option IS first in the list -- see
//     currentFirst, called on every options slice below.
//  2. selectOption() decides "current value" by reading the accessor at
//     that moment, so .Value(&x) must always be chained BEFORE
//     .Options(...), never after -- otherwise it seeds from the zero
//     value of T instead of the real default. For a string field that's
//     usually harmless (`""` rarely matches a real option), but for a
//     bool toggle `false` always equals one of the two options, silently
//     mis-seeding the cursor to whichever option happens to be false.
//  3. Deliberately no .Height() call on any of this menu's mode/toggle
//     Select fields (the repo-picker MultiSelects are the one exception --
//     see maxRepoPickerHeight). Beyond point 1's one-time seeding,
//     updateViewportHeight() re-pins `viewport.YOffset = s.selected` on
//     *every* keystroke, but only when a Height has been explicitly set;
//     left at its default (auto-sized to fit every option), the viewport
//     always grows to show the full list, and navigating away from the
//     current value no longer re-triggers the same cut.
func currentFirst[T comparable](current T, opts []huh.Option[T]) []huh.Option[T] {
	ordered := make([]huh.Option[T], 0, len(opts))
	for _, opt := range opts {
		if opt.Value == current {
			ordered = append(ordered, opt)
		}
	}
	for _, opt := range opts {
		if opt.Value != current {
			ordered = append(ordered, opt)
		}
	}
	return ordered
}

// runTargetAndPolicyMenu drives the first part of the arrow-key
// interactive menu used when tenken-cli is run with no CLI args: what to
// audit (an organization/owner via --org-url, or a single repository via
// --repo-url), whether to authenticate with a token, and the --policy file
// the flag-based path requires. The policy file is loaded here (not just
// its path resolved) so its secret_scanning and pipeline_scanning values
// can be shown as defaults that this run can still override -- unlike the
// flag-driven path in main.go, which always uses the policy file's values
// as-is with no interactive override. Any override applies only to this
// run, never written back to the file.
//
// The authenticate question is only offered for a single-repo target: an
// org scan without a token can't even list the org's repos on most
// providers, so asking there would just be a guaranteed failure later.
// Choosing "no" maps to the flag-driven --anonymous mode: the run goes
// out unauthenticated and checks that require a token report unknown (see
// scm.Anonymous), which is only meaningful for a public repo.
//
// This deliberately stops short of asking about secret/pipeline scanning:
// that's runSecretScanningMenu and runPipelineScanningMenu, called later
// by main.go's run once a token and the org's live repo list are
// available, so a "scan only specific repos" answer can be followed
// immediately by "which ones" instead of a disconnected prompt after the
// menu is done and a token's already been entered.
func runTargetAndPolicyMenu() (orgURL, repoURL, policyPath string, useToken bool, pol policy.Policy, err error) {
	policyFiles, err := yamlFilesIn(".")
	if err != nil {
		return "", "", "", true, policy.Policy{}, fmt.Errorf("discover policy files: %w", err)
	}

	var policyChoice, manualPath, orgURLInput, repoURLInput string
	isRepo := false
	useToken = true

	groups := []*huh.Group{
		huh.NewGroup(
			huh.NewSelect[bool]().
				Title("What do you want to audit?").
				Value(&isRepo).
				Options(currentFirst(isRepo, []huh.Option[bool]{
					huh.NewOption("An organization / owner", false),
					huh.NewOption("A single repository", true),
				})...),
		),
		huh.NewGroup(
			huh.NewInput().
				Title("Organization URL").
				Description("The organization/owner's page URL -- GitHub, Gitea, or Forgejo.").
				Placeholder("https://github.com/my-org").
				Validate(huh.ValidateNotEmpty()).
				Value(&orgURLInput),
		).WithHideFunc(func() bool { return isRepo }),
		huh.NewGroup(
			huh.NewInput().
				Title("Repository URL").
				Description("The repository's page URL, e.g. https://github.com/my-org/my-repo.").
				Placeholder("https://github.com/my-org/my-repo").
				Validate(huh.ValidateNotEmpty()).
				Value(&repoURLInput),
		).WithHideFunc(func() bool { return !isRepo }),
	}

	if len(policyFiles) > 0 {
		options := make([]huh.Option[string], 0, len(policyFiles)+1)
		for _, f := range policyFiles {
			options = append(options, huh.NewOption(f, f))
		}
		options = append(options, huh.NewOption("Enter path manually...", policyManualOption))

		groups = append(groups, huh.NewGroup(
			huh.NewSelect[string]().
				Title("Policy file").
				Value(&policyChoice).
				Options(options...),
		))
	} else {
		policyChoice = policyManualOption
	}

	// Pre-fill a real, acceptable-by-Enter default when a policy file was
	// found nearby -- unlike the org field, a wrong path here just fails
	// with a clear "file not found" from policy.Load, so a guessed
	// default can't silently point the audit at the wrong thing.
	if len(policyFiles) > 0 {
		manualPath = policyFiles[0]
	}

	manualGroup := huh.NewGroup(
		huh.NewInput().
			Title("Policy file path").
			Placeholder("path/to/policy.yaml").
			Validate(huh.ValidateNotEmpty()).
			Value(&manualPath).
			// Live path completion: re-globbed on every keystroke since
			// the binding is the field's own value. huh re-hashes the
			// binding on each Update and only recomputes when it changed
			// -- see huh's "Dynamic Forms" docs.
			SuggestionsFunc(func() []string {
				return matchingYAMLPaths(manualPath)
			}, &manualPath),
	)
	if len(policyFiles) > 0 {
		// Only shown if "Enter path manually..." was picked above --
		// evaluated once the form reaches this group, after policyChoice
		// has been set by the select field.
		manualGroup = manualGroup.WithHideFunc(func() bool {
			return policyChoice != policyManualOption
		})
	}

	groups = append(groups, manualGroup)

	// Only meaningful for a single-repo target -- see this function's doc
	// comment. main.go maps useToken=false to anonymous mode.
	groups = append(groups, huh.NewGroup(
		huh.NewSelect[bool]().
			Title("Authenticate with a personal access token?").
			Description("No = anonymous scan of a public repo; checks needing a token report unknown.").
			Value(&useToken).
			Options(currentFirst(useToken, []huh.Option[bool]{
				huh.NewOption("Yes, I'll enter a token", true),
				huh.NewOption("No, scan anonymously", false),
			})...),
	).WithHideFunc(func() bool { return !isRepo }))

	form := huh.NewForm(groups...).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return "", "", "", true, policy.Policy{}, fmt.Errorf("run menu: %w", err)
	}

	if policyChoice == policyManualOption {
		policyPath = manualPath
	} else {
		policyPath = policyChoice
	}

	pol, err = policy.Load(policyPath)
	if err != nil {
		return "", "", "", true, policy.Policy{}, fmt.Errorf("load policy: %w", err)
	}

	if isRepo {
		repoURL = repoURLInput
	} else {
		orgURL = orgURLInput
	}

	return orgURL, repoURL, policyPath, useToken, pol, nil
}

// runSecretScanningMenu prompts for secret_scanning.mode, which repos to
// scan when mode ends up "marked", the full/shallow clone depth, and which
// betterleaks rule IDs to ignore, pre-filled from pol's values loaded from
// the policy file, and writes whatever the operator confirms back into
// pol -- see runTargetAndPolicyMenu's doc comment on why this override is
// interactive-only and never persisted.
//
// repoNames is the org's actual, currently-existing non-archived repos
// (from listActiveRepos, obtained by main.go's run before calling this),
// so the operator picks from real names via a filterable multi-select
// instead of typing them from memory; the repo question is asked as the
// very next screen after mode, not a disconnected prompt at the end.
// Any names already in pol.SecretScanning.IncludeRepos (loaded from the
// policy file) that still exist in repoNames come pre-checked, so
// re-running an engagement's policy file doesn't lose a previous
// selection; stale names that no longer exist are silently dropped from
// the default rather than offered. If the org has no repos to pick from,
// this falls back to a comma-separated names input instead of an empty,
// unusable picker.
func runSecretScanningMenu(pol *policy.Policy, repoNames []string) error {
	mode := pol.SecretScanning.Mode
	switch mode {
	case policy.SecretScanModeAll, policy.SecretScanModeMarked, policy.SecretScanModeNone:
		// already a valid value loaded from the file -- keep it as the default
	default:
		mode = policy.SecretScanModeNone
	}

	fullHistory := !pol.SecretScanning.Shallow
	excludeCommonNoisyRule := slices.Contains(pol.SecretScanning.IgnoreRules, commonNoisyRule)
	otherIgnoreRules := strings.Join(removeString(pol.SecretScanning.IgnoreRules, commonNoisyRule), ", ")

	modeGroup := huh.NewGroup(
		huh.NewSelect[string]().
			Title("Secret scanning").
			Description("Clones repos and scans commit history for leaked credentials.").
			Value(&mode).
			Options(currentFirst(mode, []huh.Option[string]{
				huh.NewOption("Don't scan for secrets", policy.SecretScanModeNone),
				huh.NewOption("Scan every repo", policy.SecretScanModeAll),
				huh.NewOption("Scan only specific repos", policy.SecretScanModeMarked),
			})...),
	)

	hideUnlessScanning := func() bool { return mode == policy.SecretScanModeNone }
	hideUnlessMarked := func() bool { return mode != policy.SecretScanModeMarked }

	hasRepoNames := len(repoNames) > 0
	selectedRepos := make([]string, 0, len(pol.SecretScanning.IncludeRepos))
	var manualRepos string

	var repoGroup *huh.Group
	if hasRepoNames {
		existing := make(map[string]bool, len(repoNames))
		for _, name := range repoNames {
			existing[name] = true
		}
		for _, name := range pol.SecretScanning.IncludeRepos {
			if existing[name] {
				selectedRepos = append(selectedRepos, name)
			}
		}

		options := make([]huh.Option[string], 0, len(repoNames))
		for _, name := range repoNames {
			options = append(options, huh.NewOption(name, name))
		}

		height := len(options) + 2
		if height > maxRepoPickerHeight {
			height = maxRepoPickerHeight
		}

		repoGroup = huh.NewGroup(
			huh.NewMultiSelect[string]().
				Title("Repos to scan for secrets").
				Description("Space to toggle, type to filter, enter to confirm.").
				Filterable(true).
				Height(height).
				Options(options...).
				Value(&selectedRepos),
		).WithHideFunc(hideUnlessMarked)
	} else {
		manualRepos = strings.Join(pol.SecretScanning.IncludeRepos, ", ")
		repoGroup = huh.NewGroup(
			huh.NewInput().
				Title("Repos to scan for secrets").
				Description("Comma-separated repo names.").
				Placeholder("payments-api, infra-terraform").
				Validate(huh.ValidateNotEmpty()).
				Value(&manualRepos),
		).WithHideFunc(hideUnlessMarked)
	}

	depthGroup := huh.NewGroup(
		huh.NewSelect[bool]().
			Title("Scan full commit history?").
			Description("Also finds secrets already deleted from the current state.").
			Value(&fullHistory).
			Options(currentFirst(fullHistory, []huh.Option[bool]{
				huh.NewOption("Full (recommended)", true),
				huh.NewOption("Shallow", false),
			})...),
	).WithHideFunc(hideUnlessScanning)

	excludeGroup := huh.NewGroup(
		huh.NewSelect[bool]().
			Title(`Exclude the "generic-password" rule?`).
			Description("Matches any password=... assignment -- the noisiest default rule.").
			Value(&excludeCommonNoisyRule).
			Options(currentFirst(excludeCommonNoisyRule, []huh.Option[bool]{
				huh.NewOption("Exclude it", true),
				huh.NewOption("Keep it", false),
			})...),
	).WithHideFunc(hideUnlessScanning)

	otherRulesGroup := huh.NewGroup(
		huh.NewInput().
			Title("Other rule IDs to ignore").
			Description("Comma-separated, e.g. ones confirmed as false positives.").
			Placeholder("generic-api-key").
			Value(&otherIgnoreRules),
	).WithHideFunc(hideUnlessScanning)

	form := huh.NewForm(modeGroup, repoGroup, depthGroup, excludeGroup, otherRulesGroup).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run secret scanning menu: %w", err)
	}

	pol.SecretScanning.Mode = mode
	pol.SecretScanning.Shallow = !fullHistory
	if hasRepoNames {
		pol.SecretScanning.IncludeRepos = selectedRepos
	} else {
		pol.SecretScanning.IncludeRepos = splitCommaList(manualRepos)
	}

	ignoreRules := splitCommaList(otherIgnoreRules)
	if excludeCommonNoisyRule {
		ignoreRules = append([]string{commonNoisyRule}, ignoreRules...)
	}
	pol.SecretScanning.IgnoreRules = ignoreRules

	return nil
}

// runPipelineScanningMenu is runSecretScanningMenu's counterpart for
// pipeline scanning -- same mode-then-repos-then-details shape, same
// live-picker-with-manual-fallback behavior, just targeting
// pol.PipelineScanning (deliberately separate from pol.SecretScanning --
// an engagement may want the two scans turned on for different,
// non-overlapping repo sets).
func runPipelineScanningMenu(pol *policy.Policy, repoNames []string) error {
	mode := pol.PipelineScanning.Mode
	switch mode {
	case policy.PipelineScanModeAll, policy.PipelineScanModeMarked, policy.PipelineScanModeNone:
		// already a valid value loaded from the file -- keep it as the default
	default:
		mode = policy.PipelineScanModeNone
	}

	ignoreRules := strings.Join(pol.PipelineScanning.IgnoreRules, ", ")

	modeGroup := huh.NewGroup(
		huh.NewSelect[string]().
			Title("Pipeline scanning").
			Description("Clones repos and analyzes CI/CD pipelines for supply-chain risks.").
			Value(&mode).
			Options(currentFirst(mode, []huh.Option[string]{
				huh.NewOption("Don't scan pipelines", policy.PipelineScanModeNone),
				huh.NewOption("Scan every repo", policy.PipelineScanModeAll),
				huh.NewOption("Scan only specific repos", policy.PipelineScanModeMarked),
			})...),
	)

	hideUnlessMarked := func() bool { return mode != policy.PipelineScanModeMarked }

	hasRepoNames := len(repoNames) > 0
	selectedRepos := make([]string, 0, len(pol.PipelineScanning.IncludeRepos))
	var manualRepos string

	var repoGroup *huh.Group
	if hasRepoNames {
		existing := make(map[string]bool, len(repoNames))
		for _, name := range repoNames {
			existing[name] = true
		}
		for _, name := range pol.PipelineScanning.IncludeRepos {
			if existing[name] {
				selectedRepos = append(selectedRepos, name)
			}
		}

		options := make([]huh.Option[string], 0, len(repoNames))
		for _, name := range repoNames {
			options = append(options, huh.NewOption(name, name))
		}

		height := len(options) + 2
		if height > maxRepoPickerHeight {
			height = maxRepoPickerHeight
		}

		repoGroup = huh.NewGroup(
			huh.NewMultiSelect[string]().
				Title("Repos to scan for pipeline risk").
				Description("Space to toggle, type to filter, enter to confirm.").
				Filterable(true).
				Height(height).
				Options(options...).
				Value(&selectedRepos),
		).WithHideFunc(hideUnlessMarked)
	} else {
		manualRepos = strings.Join(pol.PipelineScanning.IncludeRepos, ", ")
		repoGroup = huh.NewGroup(
			huh.NewInput().
				Title("Repos to scan for pipeline risk").
				Description("Comma-separated repo names.").
				Placeholder("payments-api, infra-terraform").
				Validate(huh.ValidateNotEmpty()).
				Value(&manualRepos),
		).WithHideFunc(hideUnlessMarked)
	}

	ignoreRulesGroup := huh.NewGroup(
		huh.NewInput().
			Title("Rule IDs to ignore").
			Description("Comma-separated, e.g. ones accepted as risk.").
			Placeholder("unpinned-action").
			Value(&ignoreRules),
	).WithHideFunc(func() bool {
		return mode == policy.PipelineScanModeNone
	})

	form := huh.NewForm(modeGroup, repoGroup, ignoreRulesGroup).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run pipeline scanning menu: %w", err)
	}

	pol.PipelineScanning.Mode = mode
	if hasRepoNames {
		pol.PipelineScanning.IncludeRepos = selectedRepos
	} else {
		pol.PipelineScanning.IncludeRepos = splitCommaList(manualRepos)
	}
	pol.PipelineScanning.IgnoreRules = splitCommaList(ignoreRules)

	return nil
}

// splitCommaList parses a comma-separated free-text menu input (repo names,
// rule IDs) into trimmed, non-empty items.
func splitCommaList(s string) []string {
	var items []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			items = append(items, part)
		}
	}
	return items
}

// removeString returns items with every occurrence of s removed, preserving
// order. Used to pull commonNoisyRule out of an ignore-rules list loaded
// from the policy file before showing the rest as the "other rule IDs"
// field's default, since that rule gets its own toggle above it.
func removeString(items []string, s string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item != s {
			out = append(out, item)
		}
	}
	return out
}

// yamlFilesIn lists the non-hidden *.yaml/*.yml files in dir, to offer as
// menu choices alongside "enter path manually". filepath.Glob's "*" matches
// dotfiles too (unlike a shell glob), so without the filter a repo's
// .goreleaser.yaml would be offered as a policy file -- and, sorting
// first, would be the picker's default selection.
func yamlFilesIn(dir string) ([]string, error) {
	var files []string
	for _, pattern := range []string{"*.yaml", "*.yml"} {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			if !strings.HasPrefix(filepath.Base(m), ".") {
				files = append(files, m)
			}
		}
	}
	sort.Strings(files)
	return files, nil
}

// matchingYAMLPaths returns *.yaml/*.yml files in partial's directory, for
// live path autocomplete in the manual policy-path field. huh's inline
// suggestions match by prefix, so results are returned with the same
// directory prefix the user typed (e.g. typing "sub/p" suggests
// "sub/policy.yaml", not "policy.yaml").
func matchingYAMLPaths(partial string) []string {
	files, err := yamlFilesIn(filepath.Dir(partial))
	if err != nil {
		return nil
	}
	return files
}
