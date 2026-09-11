package clone

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

// CheckGitAvailable reports whether a git executable is on PATH. Called
// once at startup, before any API calls, whenever a clone-based
// collection source (secret scanning, pipeline scanning) is enabled --
// failing fast here beats discovering a missing git halfway through an
// org audit.
func CheckGitAvailable() error {
	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("git not found on PATH: %w", err)
	}
	return nil
}

// gitAskpassScript is invoked by git (via GIT_ASKPASS) once for a
// username prompt and once for a password prompt. Reading the token from
// TENKEN_GIT_TOKEN rather than embedding it in the clone URL keeps it out
// of the process argument list -- unlike an environment variable, argv is
// visible to any other user on the machine via `ps`.
const gitAskpassScript = `#!/bin/sh
case "$1" in
  *sername*) printf '%s' "x-access-token" ;;
  *) printf '%s' "$TENKEN_GIT_TOKEN" ;;
esac
`

// CloneRepo clones cloneURL into dir using token for HTTPS auth via ws's
// askpass helper. shallow clones only the tip commit; a full clone
// (shallow=false) fetches complete history across every branch, which is
// what lets a secret-history scan find secrets that were committed and
// later deleted. The argument list here is fixed -- only cloneURL and dir
// are ever interpolated, both positionally after "--", never as a flag --
// no caller-supplied value (policy YAML or otherwise) is ever treated as
// an extra git flag.
func CloneRepo(ctx context.Context, ws *Workspace, cloneURL, token, dir string, shallow bool) error {
	args := []string{"clone", "--quiet"}
	if shallow {
		args = append(args, "--depth", "1")
	}
	args = append(args, "--", cloneURL, dir)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(),
		"GIT_ASKPASS="+ws.askpassPath,
		"GIT_TERMINAL_PROMPT=0",
		"TENKEN_GIT_TOKEN="+token,
	)
	// Never a token in this error: the URL passed to `git clone` carries
	// no embedded credential (auth happens out-of-band via GIT_ASKPASS
	// above), so git's stderr has nothing to leak here.
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git clone: %w: %s", err, string(out))
	}
	return nil
}
