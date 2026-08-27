// Package policy loads a per-engagement YAML policy configuration and
// evaluates collected github structs against it. It makes no API calls and
// does no output formatting -- see CLAUDE.md's "Architecture" section.
package policy

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Policy is the per-engagement policy configuration loaded from YAML via
// --policy. Thresholds live here rather than in the evaluation logic, so a
// customer's requirements can change without a rebuild.
type Policy struct {
	Org OrgPolicy `yaml:"org"`
}

// OrgPolicy holds org-level policy thresholds.
type OrgPolicy struct {
	// AllowedActions is the required value of the org's Actions
	// "allowed_actions" setting (e.g. "selected", "local_only", "all").
	AllowedActions string `yaml:"allowed_actions"`
}

// Load reads and parses a policy YAML file from path.
func Load(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy file: %w", err)
	}
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy file: %w", err)
	}
	return p, nil
}
