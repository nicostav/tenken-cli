// Package clone provides the generic "clone a repo into a scratch
// directory" mechanics shared by every collection-layer source that needs
// a local working copy of a repo rather than just GitHub REST API calls --
// currently internal/secrets (betterleaks) and internal/pipelines
// (poutine). It has no opinion on what a caller does with the clone
// afterwards: no policy logic, no output formatting, no scanning -- see
// CLAUDE.md's "Architecture" section.
//
// Both betterleaks and poutine's local analyzer only ever read from a
// clone (git log / file and .git-metadata reads); neither mutates it, so
// two scanners reading the same clone directory concurrently is safe as
// long as the directory isn't removed until both are done -- see this
// package's Workspace.RemoveClone doc comment.
package clone

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// workspaceDirPrefix names every run's scratch directory so SweepStale can
// find and remove leftovers from a prior run that crashed before it could
// clean up after itself. A normal exit or a caught SIGINT/SIGTERM both
// clean up via Workspace.Close instead -- see cmd/tenken-cli's use of
// signal.NotifyContext, which turns a Ctrl-C into context cancellation so
// in-flight clone/scan calls unwind through the same deferred Close.
const workspaceDirPrefix = "tenken-scan-"

// staleAfter is how old an orphaned workspace directory must be before
// SweepStale removes it. Age-based rather than PID-liveness-based so the
// check stays simple and portable across every platform this tool ships
// for (a PID-liveness check needs OS-specific syscalls on Windows); the
// tradeoff is that a second tenken-cli run started less than this long
// ago is never mistaken for an orphan and swept out from under it.
const staleAfter = time.Hour

// Workspace is one run's scratch space for cloned repositories, created
// under the OS temp directory -- never inside the project tree or a fixed
// path under $HOME -- and removed in full by Close. Each repo gets its
// own subdirectory via CloneDir; callers should RemoveClone as soon as
// they're done with a repo's clone rather than holding every clone open
// for the whole run, to bound peak disk usage on large orgs. When more
// than one scanner is reading the same repo's clone (e.g. betterleaks and
// poutine both running against it), RemoveClone must only be called once
// every reader has actually finished -- see internal/pipelines and
// internal/secrets' callers in cmd/tenken-cli for how the two scans are
// joined before the clone is removed.
type Workspace struct {
	root        string
	askpassPath string
}

// NewWorkspace creates a new run-scoped Workspace. The directory is
// created with owner-only permissions (0700) since it will hold cloned
// customer source and, transiently, git history that may still contain
// unredacted secrets before betterleaks has processed it.
func NewWorkspace() (*Workspace, error) {
	root, err := os.MkdirTemp("", workspaceDirPrefix+"*")
	if err != nil {
		return nil, fmt.Errorf("create scan workspace: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, fmt.Errorf("lock down scan workspace permissions: %w", err)
	}

	askpassPath := filepath.Join(root, ".git-askpass.sh")
	if err := os.WriteFile(askpassPath, []byte(gitAskpassScript), 0o700); err != nil {
		return nil, fmt.Errorf("write git askpass helper: %w", err)
	}

	return &Workspace{root: root, askpassPath: askpassPath}, nil
}

// CloneDir returns the path a given repo should be cloned into.
func (w *Workspace) CloneDir(repoName string) string {
	return filepath.Join(w.root, repoName)
}

// RemoveClone deletes one repo's clone as soon as every scanner reading it
// is done, rather than waiting for Close to remove everything at the end
// of the run -- see Workspace's doc comment on bounding peak disk usage
// and on multiple scanners sharing one clone.
func (w *Workspace) RemoveClone(repoName string) error {
	return os.RemoveAll(w.CloneDir(repoName))
}

// Close removes the entire workspace. Safe to call more than once (e.g.
// once from a normal-completion defer and once from a signal-triggered
// cancellation path) -- os.RemoveAll on an already-removed path is a
// no-op, not an error.
func (w *Workspace) Close() error {
	return os.RemoveAll(w.root)
}

// SweepStale removes any workspace directories left behind by a run that
// crashed before it could clean up after itself (a hard kill or power
// loss bypasses Workspace.Close, which relies on a normal defer or a
// caught signal to run). Called once at startup, before a new Workspace
// is created, so orphans don't accumulate across repeated crashed runs.
// Best-effort: errors removing an individual stale directory don't fail
// the current run.
func SweepStale() {
	entries, err := os.ReadDir(os.TempDir())
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-staleAfter)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), workspaceDirPrefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(os.TempDir(), e.Name()))
	}
}
