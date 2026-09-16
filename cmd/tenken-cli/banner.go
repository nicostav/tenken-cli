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

// wordmark is a block-letter "TENKEN" rendered from bannerGlyphs, one row
// per line, each line the same width -- see printBanner for how it's
// centered against the info lines printed below it.
var wordmark = renderWordmark("TENKEN")

// bannerGlyphs is a fixed 7-row-tall block font, '#' for an on pixel and
// '.' for off, one entry per letter used in the wordmark above. Add
// letters here if the wordmark text ever changes.
var bannerGlyphs = map[byte][]string{
	'T': {
		"#####",
		"#####",
		"..#..",
		"..#..",
		"..#..",
		"..#..",
		"..#..",
	},
	'E': {
		"#####",
		"#....",
		"#....",
		"####.",
		"#....",
		"#....",
		"#####",
	},
	'N': {
		"#...#",
		"##..#",
		"###.#",
		"#.###",
		"#..##",
		"#...#",
		"#...#",
	},
	'K': {
		"#...#",
		"#..#.",
		"#.#..",
		"##...",
		"#.#..",
		"#..#.",
		"#...#",
	},
}

// renderWordmark lays out word's letters side by side (one space between
// glyphs) using bannerGlyphs, and converts '#'/'.' to a solid block/space.
func renderWordmark(word string) []string {
	height := len(bannerGlyphs[word[0]])
	rows := make([]string, height)
	for i, ch := range []byte(word) {
		glyph := bannerGlyphs[ch]
		for r := 0; r < height; r++ {
			if i > 0 {
				rows[r] += " "
			}
			for _, px := range glyph[r] {
				if px == '#' {
					rows[r] += "█"
				} else {
					rows[r] += " "
				}
			}
		}
	}
	return rows
}

// printBanner writes tenken-cli's startup banner to w: a block-letter
// "TENKEN" wordmark, with the tagline and version/start-time info printed
// as plain centered lines below it (not boxed together with the art), so
// an interactive run has a clear "this is what's about to happen" moment
// before the token prompt/menu appears. color controls whether the
// wordmark is styled -- see colorEnabled in main.go.
func printBanner(w io.Writer, startedAt time.Time, color bool) error {
	width := len(wordmark[0])

	info := []string{
		"CI/CD security audit for GitHub",
		"by nicostav",
		fmt.Sprintf("version %s | started %s", version, startedAt.Format(time.RFC3339)),
	}

	var err error
	printf := func(format string, args ...any) {
		if err != nil {
			return
		}
		_, err = fmt.Fprintf(w, format, args...)
	}

	wrap := func(s string) string {
		if !color {
			return s
		}
		return "\x1b[1;32m" + s + "\x1b[0m"
	}

	printf("\n")
	for _, l := range wordmark {
		printf("%s\n", wrap(l))
	}
	printf("\n")
	for _, l := range info {
		printf("%s\n", center(l, width))
	}
	printf("\n")

	return err
}

// center pads s with leading/trailing spaces to width, favoring an extra
// leading space over a trailing one when the padding is odd. s is left
// as-is (no truncation) if it's already at or beyond width.
func center(s string, width int) string {
	pad := width - len(s)
	if pad <= 0 {
		return s
	}
	left := pad / 2
	right := pad - left
	return strings.Repeat(" ", left) + s + strings.Repeat(" ", right)
}
