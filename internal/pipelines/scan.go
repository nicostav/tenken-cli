package pipelines

import (
	"context"
	"fmt"

	"github.com/boostsecurityio/poutine/analyze"
	"github.com/boostsecurityio/poutine/formatters/noop"
	"github.com/boostsecurityio/poutine/models"
	"github.com/boostsecurityio/poutine/opa"
	"github.com/boostsecurityio/poutine/providers/gitops"
	"github.com/boostsecurityio/poutine/providers/local"
)

// ScanRepo analyzes dir -- an already-cloned repository (see this
// package's doc comment: cloning is internal/clone's job, shared with
// internal/secrets' betterleaks scan against the same directory) -- for
// CI/CD pipeline supply-chain risks using poutine. A scan failure (the
// path isn't a git repo, or poutine's analysis errors) degrades to an
// Unknown result rather than a hard error, consistent with how the rest
// of this tool treats a check that couldn't run (see internal/github's
// 403 handling and internal/secrets.ScanRepo) -- so one repo's scan
// failing doesn't abort the whole audit.
//
// Every rule ID poutine finds is returned unfiltered: which rule IDs an
// engagement wants ignored is a policy decision, evaluated by
// policy.EvaluatePipelineScan, not this collection-layer function -- see
// CLAUDE.md's "Architecture" section.
func ScanRepo(ctx context.Context, dir string) (*ScanResult, error) {
	cfg := models.DefaultConfig()

	opaClient, err := opa.NewOpa(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("load default poutine ruleset: %w", err)
	}

	scmClient, err := local.NewGitSCMClient(ctx, dir, nil)
	if err != nil {
		return &ScanResult{Unknown: true, UnknownReason: fmt.Sprintf("could not open local repo: %s", err)}, nil
	}

	gitClient := gitops.NewLocalGitClient(nil)
	analyzer := analyze.NewAnalyzer(scmClient, gitClient, &noop.Format{}, cfg, opaClient)

	pkg, err := analyzer.AnalyzeLocalRepo(ctx, dir)
	if err != nil {
		return &ScanResult{Unknown: true, UnknownReason: fmt.Sprintf("poutine analysis failed: %s", err)}, nil
	}

	result := &ScanResult{}
	rules := pkg.FindingsResults.Rules
	for _, f := range pkg.FindingsResults.Findings {
		rule := rules[f.RuleId]
		result.Findings = append(result.Findings, Finding{
			RuleID:      f.RuleId,
			Title:       rule.Title,
			Description: rule.Description,
			Severity:    rule.Level,
			Path:        f.Meta.Path,
			Line:        f.Meta.Line,
			Job:         f.Meta.Job,
			Step:        f.Meta.Step,
			Detail:      f.Meta.Details,
		})
	}

	return result, nil
}
