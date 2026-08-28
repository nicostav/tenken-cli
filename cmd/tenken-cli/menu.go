package main

import (
	"fmt"
	"path/filepath"
	"sort"

	"github.com/charmbracelet/huh"
)

// policyManualOption is the sentinel value for "let me type a path" in the
// policy file select menu.
const policyManualOption = "__manual__"

// runMenu drives the arrow-key interactive menu used when tenken-cli is
// run with no CLI args, prompting for the same --org/--policy values the
// flag-based path requires. Token entry is unaffected -- it still goes
// through readToken (GITHUB_TOKEN fallback, masked stdin prompt) after
// this returns.
func runMenu() (org, policyPath string, err error) {
	policyFiles, err := yamlFilesIn(".")
	if err != nil {
		return "", "", fmt.Errorf("discover policy files: %w", err)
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
		return "", "", fmt.Errorf("run menu: %w", err)
	}

	if policyChoice == policyManualOption {
		policyPath = manualPath
	} else {
		policyPath = policyChoice
	}

	return org, policyPath, nil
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
