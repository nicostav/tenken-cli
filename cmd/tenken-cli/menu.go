package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/charmbracelet/huh"

	"git.disroot.org/nicostav/tenken-cli/internal/policy"
)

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

	return org, policyPath, pol, nil
}

// runSecretScanningMenu prompts for secret_scanning.mode (and, depending
// on the answer, include_repos or the full/shallow clone depth),
// pre-filled from pol's values loaded from the policy file, and writes
// whatever the operator confirms back into pol -- see runMenu's doc
// comment on why this override is interactive-only and never persisted.
func runSecretScanningMenu(pol *policy.Policy) error {
	mode := pol.SecretScanning.Mode
	switch mode {
	case policy.SecretScanModeAll, policy.SecretScanModeMarked, policy.SecretScanModeNone:
		// already a valid value loaded from the file -- keep it as the default
	default:
		mode = policy.SecretScanModeNone
	}

	includeRepos := strings.Join(pol.SecretScanning.IncludeRepos, ", ")
	fullHistory := !pol.SecretScanning.Shallow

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

	reposGroup := huh.NewGroup(
		huh.NewInput().
			Title("Repos to scan").
			Description("Comma-separated repo names.").
			Placeholder("payments-api, infra-terraform").
			Validate(huh.ValidateNotEmpty()).
			Value(&includeRepos),
	).WithHideFunc(func() bool {
		return mode != policy.SecretScanModeMarked
	})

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

	form := huh.NewForm(modeGroup, reposGroup, depthGroup).WithTheme(tenkenTheme())
	if err := form.Run(); err != nil {
		return fmt.Errorf("run secret scanning menu: %w", err)
	}

	pol.SecretScanning.Mode = mode
	pol.SecretScanning.Shallow = !fullHistory
	if mode == policy.SecretScanModeMarked {
		pol.SecretScanning.IncludeRepos = splitRepoNames(includeRepos)
	}

	return nil
}

// splitRepoNames parses a comma-separated repo list from the secret
// scanning menu's free-text input into trimmed, non-empty names.
func splitRepoNames(s string) []string {
	var names []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			names = append(names, part)
		}
	}
	return names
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
