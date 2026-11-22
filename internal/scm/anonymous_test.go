package scm

import (
	"context"
	"errors"
	"testing"
)

// fakeClient implements Client with canned results, so the Anonymous
// decorator's behavior can be tested without any HTTP.
type fakeClient struct {
	repo             *Repo
	repoErr          error
	branchProtection *BranchProtection
	workflowPerms    *WorkflowPermissions
	workflowPermsErr error
	envs             *EnvironmentList
	envsErr          error
	secretNames      *SecretNames
	secretNamesErr   error
	orgSettings      *OrgSettings
	tokenExp         string
}

func (f *fakeClient) ListRepos(ctx context.Context, org string) ([]Repo, error) {
	return []Repo{{Name: "r1"}}, nil
}

func (f *fakeClient) GetRepo(ctx context.Context, owner, repo string) (*Repo, error) {
	return f.repo, f.repoErr
}

func (f *fakeClient) ListBranches(ctx context.Context, owner, repo string) (*BranchList, error) {
	return &BranchList{Names: []string{"main"}}, nil
}

func (f *fakeClient) GetBranchProtection(ctx context.Context, owner, repo, branch string) (*BranchProtection, error) {
	if f.branchProtection != nil {
		return f.branchProtection, nil
	}
	// Stand-in for what a provider returns anonymously on a public repo:
	// a 404, mapped to a *verified* unprotected branch.
	return &BranchProtection{Branch: branch, Protected: false}, nil
}

func (f *fakeClient) HasCodeownersFile(ctx context.Context, owner, repo string) (*CodeownersCheck, error) {
	return &CodeownersCheck{Exists: true}, nil
}

func (f *fakeClient) GetDefaultWorkflowPermissions(ctx context.Context, owner, repo string) (*WorkflowPermissions, error) {
	return f.workflowPerms, f.workflowPermsErr
}

func (f *fakeClient) ListEnvironments(ctx context.Context, owner, repo string) (*EnvironmentList, error) {
	return f.envs, f.envsErr
}

func (f *fakeClient) ListRepoSecretAndVariableNames(ctx context.Context, owner, repo string) (*SecretNames, error) {
	return f.secretNames, f.secretNamesErr
}

func (f *fakeClient) GetOrgSettings(ctx context.Context, org string) (*OrgSettings, error) {
	return f.orgSettings, nil
}

func (f *fakeClient) ListOutsideCollaborators(ctx context.Context, org string) (*OutsideCollaborators, error) {
	return &OutsideCollaborators{Count: 3}, nil
}

func (f *fakeClient) GetOrgActionsPermissions(ctx context.Context, org string) (*OrgActionsPermissions, error) {
	return &OrgActionsPermissions{AllowedActions: "all"}, nil
}

func (f *fakeClient) ListOrganizationRunners(ctx context.Context, org string) (*RunnerList, error) {
	return &RunnerList{}, nil
}

func (f *fakeClient) TokenExpiration(ctx context.Context) (string, bool, error) {
	return f.tokenExp, true, nil
}

func TestAnonymousBranchProtectionNeverReads404AsUnprotected(t *testing.T) {
	c := Anonymous(&fakeClient{})
	bp, err := c.GetBranchProtection(context.Background(), "o", "r", "main")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bp.Unknown || bp.Protected {
		t.Fatalf("got %+v, want Unknown=true (an anonymous 404 must not read as Protected=false)", bp)
	}
	if bp.UnknownReason != anonymousReason {
		t.Fatalf("UnknownReason = %q, want %q", bp.UnknownReason, anonymousReason)
	}
}

func TestAnonymousPublicMethodsPassThrough(t *testing.T) {
	c := Anonymous(&fakeClient{repo: &Repo{Name: "r", CloneURL: "https://example.com/o/r.git"}})
	ctx := context.Background()

	repos, err := c.ListRepos(ctx, "o")
	if err != nil || len(repos) != 1 || repos[0].Name != "r1" {
		t.Fatalf("ListRepos = %+v, %v", repos, err)
	}
	r, err := c.GetRepo(ctx, "o", "r")
	if err != nil || r == nil || r.Name != "r" {
		t.Fatalf("GetRepo = %+v, %v", r, err)
	}
	bl, err := c.ListBranches(ctx, "o", "r")
	if err != nil || len(bl.Names) != 1 || bl.Names[0] != "main" {
		t.Fatalf("ListBranches = %+v, %v", bl, err)
	}
	co, err := c.HasCodeownersFile(ctx, "o", "r")
	if err != nil || !co.Exists {
		t.Fatalf("HasCodeownersFile = %+v, %v", co, err)
	}
}

func TestAnonymousAuthGatedMethods(t *testing.T) {
	ctx := context.Background()

	t.Run("underlying error becomes Unknown, not an error", func(t *testing.T) {
		c := Anonymous(&fakeClient{workflowPermsErr: errors.New("404 not found")})
		wp, err := c.GetDefaultWorkflowPermissions(ctx, "o", "r")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !wp.Unknown || wp.UnknownReason != anonymousReason {
			t.Fatalf("got %+v, want Unknown with anonymousReason", wp)
		}
	})

	t.Run("underlying Unknown is re-reasoned", func(t *testing.T) {
		c := Anonymous(&fakeClient{envs: &EnvironmentList{Unknown: true, UnknownReason: "403 from provider"}})
		envs, err := c.ListEnvironments(ctx, "o", "r")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !envs.Unknown || envs.UnknownReason != anonymousReason {
			t.Fatalf("got %+v, want Unknown with anonymousReason", envs)
		}
	})

	t.Run("NotApplicable is preserved, not collapsed into Unknown", func(t *testing.T) {
		c := Anonymous(&fakeClient{envs: &EnvironmentList{NotApplicable: true, NotApplicableReason: "provider has no such concept"}})
		envs, err := c.ListEnvironments(ctx, "o", "r")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !envs.NotApplicable || envs.Unknown {
			t.Fatalf("got %+v, want NotApplicable preserved", envs)
		}
	})

	t.Run("secret names error becomes Unknown", func(t *testing.T) {
		c := Anonymous(&fakeClient{secretNamesErr: errors.New("404 not found")})
		sn, err := c.ListRepoSecretAndVariableNames(ctx, "o", "r")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sn.Unknown || sn.UnknownReason != anonymousReason {
			t.Fatalf("got %+v, want Unknown with anonymousReason", sn)
		}
	})

	t.Run("org-level methods become Unknown", func(t *testing.T) {
		c := Anonymous(&fakeClient{orgSettings: &OrgSettings{Unknown: true, UnknownReason: "403"}})
		os, err := c.GetOrgSettings(ctx, "o")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !os.Unknown || os.UnknownReason != anonymousReason {
			t.Fatalf("got %+v, want Unknown with anonymousReason", os)
		}
	})

	t.Run("org settings that came back successfully are still Unknown anonymously", func(t *testing.T) {
		// Anonymously GitHub omits the admin-only org fields even for public
		// orgs, so a 200 with zero values must not evaluate as verified.
		c := Anonymous(&fakeClient{orgSettings: &OrgSettings{DefaultRepositoryPermission: "", TwoFactorRequirementEnabled: false}})
		os, err := c.GetOrgSettings(ctx, "o")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !os.Unknown || os.UnknownReason != anonymousReason {
			t.Fatalf("got %+v, want Unknown with anonymousReason", os)
		}
	})

	t.Run("org settings NotApplicable is preserved", func(t *testing.T) {
		c := Anonymous(&fakeClient{orgSettings: &OrgSettings{NotApplicable: true, NotApplicableReason: "provider has no such setting"}})
		os, err := c.GetOrgSettings(ctx, "o")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !os.NotApplicable || os.Unknown {
			t.Fatalf("got %+v, want NotApplicable preserved", os)
		}
	})
}

func TestAnonymousTokenExpirationNotCheckable(t *testing.T) {
	c := Anonymous(&fakeClient{tokenExp: "2030-01-01"})
	exp, checkable, err := c.TokenExpiration(context.Background())
	if err != nil || checkable || exp != "" {
		t.Fatalf("got %q, %v, %v; want empty, checkable=false, nil error", exp, checkable, err)
	}
}

func TestAnonymousRepoSecurityFeaturesFlaggedUnknown(t *testing.T) {
	ctx := context.Background()

	t.Run("known features are marked unknown", func(t *testing.T) {
		c := Anonymous(&fakeClient{repo: &Repo{Name: "r", SecurityFeaturesKnown: true, SecretScanningStatus: ""}})
		r, err := c.GetRepo(ctx, "o", "r")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !r.SecurityFeaturesUnknown || r.SecurityFeaturesUnknownReason != anonymousReason {
			t.Fatalf("got %+v, want SecurityFeaturesUnknown with anonymousReason", r)
		}
	})

	t.Run("provider without the fields keeps NotApplicable semantics", func(t *testing.T) {
		c := Anonymous(&fakeClient{repo: &Repo{Name: "r", SecurityFeaturesKnown: false}})
		r, err := c.GetRepo(ctx, "o", "r")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.SecurityFeaturesUnknown {
			t.Fatalf("got %+v, want SecurityFeaturesUnknown=false for a provider with no such fields", r)
		}
	})

	t.Run("ListRepos flags every repo", func(t *testing.T) {
		// fakeListClient.ListRepos returns a repo with SecurityFeaturesKnown=true.
		c := Anonymous(&fakeListClient{})
		repos, err := c.ListRepos(ctx, "o")
		if err != nil || len(repos) != 1 || !repos[0].SecurityFeaturesUnknown {
			t.Fatalf("ListRepos = %+v, %v; want SecurityFeaturesUnknown=true", repos, err)
		}
	})
}

// fakeListClient returns repos with SecurityFeaturesKnown=true from
// ListRepos.
type fakeListClient struct{ fakeClient }

func (f *fakeListClient) ListRepos(ctx context.Context, org string) ([]Repo, error) {
	return []Repo{{Name: "r1", SecurityFeaturesKnown: true}}, nil
}
