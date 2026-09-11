package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/huh"

	"git.disroot.org/nicostav/tenken-cli/internal/policy"
)

// maxRepoPickerHeight caps the secret-scanning repo picker's visible option
// list so a large org doesn't blow past a normal terminal height -- huh
// scrolls within whatever height it's given, and Filterable lets the
// operator narrow the list by typing instead of scrolling.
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

// runMenu drives the arrow-key interactive menu used when tenken-cli is
// run with no CLI args, prompting for the same --org/--policy values the
// flag-based path requires, plus a secret-scanning step: the policy file
// is loaded here (not just its path resolved) so its secret_scanning
// values can be shown as defaults that this run can still override --
// unlike the flag-driven path in main.go, which always uses the policy
// file's values as-is with no interactive override. Any override applies
// only to this run, never written back to the file. Token entry is
// unaffected -- it still goes through readToken (GITHUB_TOKEN fallback,
// masked stdin prompt) after this returns.
func runMenu() (org, policyPath string, pol policy.Policy, err error) {
	policyFiles, err := yamlFilesIn(".")
	if err != nil {
		return "", "", policy.Policy{}, fmt.Errorf("discover policy files: %w", err)
	}

	var policyChoice, manualPath string

	fields := []huh.Field{
		huh.NewInput().
			Title("GitHub organization").
			Placeholder("my-org").
			Validate(huh.ValidateNotEmpty()).
			Value(&org),
	}

	if len(policyFiles) > 0 {
		options := make([]huh.Option[string], 0, len(policyFiles)+1)
		for _, f := range policyFiles {
			options = append(options, huh.NewOption(f, f))
		}
		options = append(options, huh.NewOption("Enter path manually...", policyManualOption))

		fields = append(fields,
			huh.NewSelect[string]().
				Title("Policy file").
				Options(options...).
				Value(&policyChoice),
		)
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

	form := huh.NewForm(huh.NewGroup(fields...), manualGroup).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return "", "", policy.Policy{}, fmt.Errorf("run menu: %w", err)
	}

	if policyChoice == policyManualOption {
		policyPath = manualPath
	} else {
		policyPath = policyChoice
	}

	pol, err = policy.Load(policyPath)
	if err != nil {
		return "", "", policy.Policy{}, fmt.Errorf("load policy: %w", err)
	}

	if err := runSecretScanningMenu(&pol); err != nil {
		return "", "", policy.Policy{}, err
	}

	if err := runPipelineScanningMenu(&pol); err != nil {
		return "", "", policy.Policy{}, err
	}

	return org, policyPath, pol, nil
}

// runSecretScanningMenu prompts for secret_scanning.mode, the full/shallow
// clone depth, and which betterleaks rule IDs to ignore, pre-filled from
// pol's values loaded from the policy file, and writes whatever the
// operator confirms back into pol -- see runMenu's doc comment on why this
// override is interactive-only and never persisted. It does NOT ask which
// repos to scan when mode is "marked" -- that requires the live repo list,
// which isn't available until after a token is obtained, so it's handled
// afterwards by runSecretScanningRepoPickerMenu (see main.go's run for the
// ordering).
func runSecretScanningMenu(pol *policy.Policy) error {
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
			Description("Clones repos locally and scans commit history for leaked credentials.").
			Options(
				huh.NewOption("Don't scan for secrets", policy.SecretScanModeNone),
				huh.NewOption("Scan every repo", policy.SecretScanModeAll),
				huh.NewOption("Scan only specific repos", policy.SecretScanModeMarked),
			).
			Value(&mode),
	)

	depthGroup := huh.NewGroup(
		huh.NewConfirm().
			Title("Scan full commit history?").
			Description("Full finds secrets that were committed and later deleted -- the main reason to run this check. Shallow only looks at the current state, which is faster but blind to anything already removed.").
			Affirmative("Full (recommended)").
			Negative("Shallow").
			Value(&fullHistory),
	).WithHideFunc(func() bool {
		return mode == policy.SecretScanModeNone
	})

	ignoreRulesGroup := huh.NewGroup(
		huh.NewConfirm().
			Title(`Exclude the "generic-password" rule?`).
			Description(`betterleaks' generic hardcoded-password rule matches any "password = ..."-shaped assignment or login(...) call, which makes it the noisiest rule in the default set. Excluding it drops password-literal matches from findings entirely for this run -- every other rule (API keys, tokens, private keys, etc.) is unaffected.`).
			Affirmative("Exclude it").
			Negative("Keep it").
			Value(&excludeCommonNoisyRule),
		huh.NewInput().
			Title("Other rule IDs to ignore").
			Description("Comma-separated betterleaks rule IDs, e.g. ones you've confirmed as false positives from a prior run's findings.").
			Placeholder("generic-api-key").
			Value(&otherIgnoreRules),
	).WithHideFunc(func() bool {
		return mode == policy.SecretScanModeNone
	})

	form := huh.NewForm(modeGroup, depthGroup, ignoreRulesGroup).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run secret scanning menu: %w", err)
	}

	pol.SecretScanning.Mode = mode
	pol.SecretScanning.Shallow = !fullHistory

	ignoreRules := splitCommaList(otherIgnoreRules)
	if excludeCommonNoisyRule {
		ignoreRules = append([]string{commonNoisyRule}, ignoreRules...)
	}
	pol.SecretScanning.IgnoreRules = ignoreRules

	return nil
}

// runSecretScanningRepoPickerMenu asks which repos to scan for secrets by
// presenting repoNames (the org's actual, currently-existing non-archived
// repos, from listActiveRepos) as a filterable multi-select, instead of
// requiring the operator to type exact repo names from memory. It's a
// no-op unless pol.SecretScanning.Mode is "marked". Any names already in
// pol.SecretScanning.IncludeRepos (loaded from the policy file) that still
// exist in repoNames come pre-checked, so re-running an engagement's
// policy file doesn't lose a previous selection; stale names that no
// longer exist are silently dropped from the default rather than offered.
//
// If the org has no repos to pick from, this falls back to the old
// type-the-names input (runSecretScanningManualRepoMenu) rather than
// showing an empty, unusable picker.
func runSecretScanningRepoPickerMenu(pol *policy.Policy, repoNames []string) error {
	if pol.SecretScanning.Mode != policy.SecretScanModeMarked {
		return nil
	}

	if len(repoNames) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no repositories found to pick from; falling back to manual entry")
		return runSecretScanningManualRepoMenu(pol)
	}

	existing := make(map[string]bool, len(repoNames))
	for _, name := range repoNames {
		existing[name] = true
	}
	selected := make([]string, 0, len(pol.SecretScanning.IncludeRepos))
	for _, name := range pol.SecretScanning.IncludeRepos {
		if existing[name] {
			selected = append(selected, name)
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

	form := huh.NewForm(huh.NewGroup(
		huh.NewMultiSelect[string]().
			Title("Repos to scan for secrets").
			Description("Space to toggle, type to filter, enter to confirm.").
			Filterable(true).
			Height(height).
			Options(options...).
			Value(&selected),
	)).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run secret scanning repo picker: %w", err)
	}

	pol.SecretScanning.IncludeRepos = selected
	return nil
}

// runSecretScanningManualRepoMenu is the fallback comma-separated-names
// input used when there's no live repo list to build a picker from -- see
// runSecretScanningRepoPickerMenu.
func runSecretScanningManualRepoMenu(pol *policy.Policy) error {
	includeRepos := strings.Join(pol.SecretScanning.IncludeRepos, ", ")

	form := huh.NewForm(huh.NewGroup(
		huh.NewInput().
			Title("Repos to scan").
			Description("Comma-separated repo names.").
			Placeholder("payments-api, infra-terraform").
			Validate(huh.ValidateNotEmpty()).
			Value(&includeRepos),
	)).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run secret scanning repo menu: %w", err)
	}

	pol.SecretScanning.IncludeRepos = splitCommaList(includeRepos)
	return nil
}

// runPipelineScanningMenu prompts for pipeline_scanning.mode and which
// poutine rule IDs to ignore, pre-filled from pol's values loaded from the
// policy file -- same override-is-interactive-only-and-never-persisted
// rule as runSecretScanningMenu. It does NOT ask which repos to scan when
// mode is "marked" -- see runPipelineScanningRepoPickerMenu, called
// afterwards once the live repo list is available (see main.go's run for
// the ordering).
func runPipelineScanningMenu(pol *policy.Policy) error {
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
			Description("Clones repos locally and analyzes CI/CD pipeline definitions for supply-chain risks (poutine).").
			Options(
				huh.NewOption("Don't scan pipelines", policy.PipelineScanModeNone),
				huh.NewOption("Scan every repo", policy.PipelineScanModeAll),
				huh.NewOption("Scan only specific repos", policy.PipelineScanModeMarked),
			).
			Value(&mode),
	)

	ignoreRulesGroup := huh.NewGroup(
		huh.NewInput().
			Title("Rule IDs to ignore").
			Description("Comma-separated poutine rule IDs, e.g. ones you've confirmed as accepted risk from a prior run's findings.").
			Placeholder("unpinned-action").
			Value(&ignoreRules),
	).WithHideFunc(func() bool {
		return mode == policy.PipelineScanModeNone
	})

	form := huh.NewForm(modeGroup, ignoreRulesGroup).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run pipeline scanning menu: %w", err)
	}

	pol.PipelineScanning.Mode = mode
	pol.PipelineScanning.IgnoreRules = splitCommaList(ignoreRules)

	return nil
}

// runPipelineScanningRepoPickerMenu is runSecretScanningRepoPickerMenu's
// counterpart for pipeline scanning -- same filterable-multi-select
// behavior, same fallback to manual entry when there's no live repo list,
// just targeting pol.PipelineScanning.IncludeRepos (deliberately separate
// from pol.SecretScanning.IncludeRepos -- an engagement may want the two
// scans turned on for different, non-overlapping repo sets).
func runPipelineScanningRepoPickerMenu(pol *policy.Policy, repoNames []string) error {
	if pol.PipelineScanning.Mode != policy.PipelineScanModeMarked {
		return nil
	}

	if len(repoNames) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no repositories found to pick from; falling back to manual entry")
		return runPipelineScanningManualRepoMenu(pol)
	}

	existing := make(map[string]bool, len(repoNames))
	for _, name := range repoNames {
		existing[name] = true
	}
	selected := make([]string, 0, len(pol.PipelineScanning.IncludeRepos))
	for _, name := range pol.PipelineScanning.IncludeRepos {
		if existing[name] {
			selected = append(selected, name)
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

	form := huh.NewForm(huh.NewGroup(
		huh.NewMultiSelect[string]().
			Title("Repos to scan for pipeline risk").
			Description("Space to toggle, type to filter, enter to confirm.").
			Filterable(true).
			Height(height).
			Options(options...).
			Value(&selected),
	)).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run pipeline scanning repo picker: %w", err)
	}

	pol.PipelineScanning.IncludeRepos = selected
	return nil
}

// runPipelineScanningManualRepoMenu is runSecretScanningManualRepoMenu's
// counterpart for pipeline scanning -- see runPipelineScanningRepoPickerMenu.
func runPipelineScanningManualRepoMenu(pol *policy.Policy) error {
	includeRepos := strings.Join(pol.PipelineScanning.IncludeRepos, ", ")

	form := huh.NewForm(huh.NewGroup(
		huh.NewInput().
			Title("Repos to scan").
			Description("Comma-separated repo names.").
			Placeholder("payments-api, infra-terraform").
			Validate(huh.ValidateNotEmpty()).
			Value(&includeRepos),
	)).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run pipeline scanning repo menu: %w", err)
	}

	pol.PipelineScanning.IncludeRepos = splitCommaList(includeRepos)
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

// yamlFilesIn lists *.yaml/*.yml files in dir, to offer as menu choices
// alongside "enter path manually".
func yamlFilesIn(dir string) ([]string, error) {
	var files []string
	for _, pattern := range []string{"*.yaml", "*.yml"} {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		files = append(files, matches...)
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
