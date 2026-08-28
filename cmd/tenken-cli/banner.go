package main

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// version is tenken-cli's release version, overridden at build time via
// -ldflags "-X main.version=vX.Y.Z" once the goreleaser pipeline described
// in CLAUDE.md's "Release pipeline" section exists. Local/dev builds keep
// the "dev" default.
var version = "dev"

// printBanner writes tenken-cli's startup banner to w -- a boxed title,
// version, and start time -- so an interactive run has a clear "this is
// what's about to happen" moment before the token prompt/menu appears.
// The box is sized from its own content rather than hand-aligned, so it
// can't end up lopsided if the text ever changes.
func printBanner(w io.Writer, startedAt time.Time) error {
	lines := []string{
		"T E N K E N - C L I",
		"CI/CD security audit for GitHub",
		fmt.Sprintf("version %s | started %s", version, startedAt.Format(time.RFC3339)),
	}

	width := 0
	for _, l := range lines {
		if len(l) > width {
			width = len(l)
		}
	}
	width += 4 // 2 spaces of padding on each side

	border := "+" + strings.Repeat("-", width) + "+"

	var err error
	printf := func(format string, args ...any) {
		if err != nil {
			return
		}
		_, err = fmt.Fprintf(w, format, args...)
	}

	printf("%s\n", border)
	for _, l := range lines {
		pad := width - len(l)
		left := pad / 2
		right := pad - left
		printf("|%s%s%s|\n", strings.Repeat(" ", left), l, strings.Repeat(" ", right))
	}
	printf("%s\n", border)
	printf("\n")

	return err
}
