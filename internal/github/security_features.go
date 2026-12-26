package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"

	"github.com/nicostav/tenken-cli/internal/scm"
)

const (
	statusEnabled  = "enabled"
	statusDisabled = "disabled"
)

// codeScanningFromSettings is the cheap first signal for code scanning: the
// repo object's security_and_analysis block. GitHub Advanced Security (the
// older product) and Code Security (the newer one) both bundle code
// scanning. It only ever proves "enabled": a repo using CodeQL default
// setup or a CodeQL workflow can show neither as enabled, so "not enabled"
// here is not conclusive -- see enrichSecurityFeatures.
func codeScanningFromSettings(sa *gogithub.SecurityAndAnalysis) string {
	if sa.GetAdvancedSecurity().GetStatus() == statusEnabled || sa.GetCodeSecurity().GetStatus() == statusEnabled {
		return statusEnabled
	}
	return ""
}

// enrichSecurityFeatures replaces the proxy values from the repo object
// with what the dedicated endpoints report, because security_and_analysis
// misses real setups:
//
//   - Code scanning: CodeQL default setup, or a CodeQL/other SARIF workflow
//     (advanced setup), is not reflected in advanced_security. It counts as
//     enabled if the repo settings say so, default setup is "configured",
//     or the repo has at least one code scanning analysis.
//   - Dependabot security updates: read from /automated-security-fixes,
//     which is authoritative; the repo list's security_and_analysis block
//     is often absent.
//
// A feature that no signal shows as enabled is "disabled" only if the
// dedicated endpoint answered; if it was forbidden, the check is marked
// unknown instead. Skipped for the unauthenticated client.
func (c *Client) enrichSecurityFeatures(ctx context.Context, owner string, r *scm.Repo) {
	if !c.authed {
		return
	}

	if r.CodeScanningStatus != statusEnabled {
		r.CodeScanningStatus, r.CodeScanningUnknownReason = c.codeScanningStatus(ctx, owner, r.Name)
	}

	if r.DependabotSecurityUpdatesStatus != statusEnabled {
		r.DependabotSecurityUpdatesStatus, r.DependabotSecurityUpdatesUnknownReason = c.dependabotSecurityUpdatesStatus(ctx, owner, r.Name)
	}
}

func isStatus(resp *gogithub.Response, code int) bool {
	return resp != nil && resp.StatusCode == code
}

func (c *Client) codeScanningStatus(ctx context.Context, owner, repo string) (status, unknownReason string) {
	var setupErr error
	setup, resp, err := c.gh.CodeScanning.GetDefaultSetupConfiguration(ctx, owner, repo)
	switch {
	case err == nil:
		if setup.GetState() == "configured" {
			return statusEnabled, ""
		}
	case isStatus(resp, http.StatusNotFound):
		// Nothing configured, or the endpoint isn't available for this repo.
	default:
		setupErr = err
	}

	// Advanced setup: a workflow (CodeQL or any SARIF uploader) that has
	// produced at least one analysis.
	analyses, resp, err := c.gh.CodeScanning.ListAnalysesForRepo(ctx, owner, repo, &gogithub.AnalysesListOptions{
		ListOptions: gogithub.ListOptions{PerPage: 1},
	})
	if err == nil && len(analyses) > 0 {
		return statusEnabled, ""
	}

	// Without a positive signal, "disabled" is only a verified result if
	// default setup was actually readable.
	if setupErr != nil {
		return "", describeFeatureErr("code scanning", setupErr)
	}
	// The analyses call failing with anything but 403/404 (404 = no
	// analyses, 403 = code scanning unavailable for the repo) doesn't
	// change the verdict from default setup, but a 5xx or network error
	// means we haven't really looked.
	if err != nil && !isStatus(resp, http.StatusNotFound) && !isStatus(resp, http.StatusForbidden) {
		return "", describeFeatureErr("code scanning", err)
	}
	return statusDisabled, ""
}

func (c *Client) dependabotSecurityUpdatesStatus(ctx context.Context, owner, repo string) (status, unknownReason string) {
	fixes, resp, err := c.gh.Repositories.GetAutomatedSecurityFixes(ctx, owner, repo)
	switch {
	case err == nil:
		if fixes.GetEnabled() {
			return statusEnabled, ""
		}
		return statusDisabled, ""
	case isStatus(resp, http.StatusNotFound):
		// GitHub answers 404 when automated security fixes aren't enabled.
		return statusDisabled, ""
	default:
		return "", describeFeatureErr("dependabot security updates", err)
	}
}

func describeFeatureErr(feature string, err error) string {
	var ghErr *gogithub.ErrorResponse
	if errors.As(err, &ghErr) && ghErr.Response != nil && ghErr.Response.StatusCode == http.StatusForbidden {
		return forbiddenReason(err)
	}
	return fmt.Sprintf("%s: %v", feature, err)
}
