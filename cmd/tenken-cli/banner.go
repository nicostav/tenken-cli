package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mattn/go-runewidth"
)

// version is tenken-cli's release version, overridden at build time via
// -ldflags "-X main.version=vX.Y.Z" once the goreleaser pipeline described
// in CLAUDE.md's "Release pipeline" section exists. Local/dev builds keep
// the "dev" default.
var version = "dev"

// wordmark is a block-letter "TENKEN" rendered from bannerGlyphs with a
// one-cell drop shadow, one row per line, each line the same rune-width --
// see printBanner for how it's centered against the info lines printed
// below it. See renderWordmark for the shadow layout.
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
// glyphs) using bannerGlyphs, then overlays a one-cell drop shadow ('░',
// offset one row down and one column right) behind the solid strokes
// ('█') for a stamped/embossed look -- a nod to the tool's namesake, 点検
// (tenken), the Japanese word for "inspection" this audit tool is named
// after (see the subtitle printBanner adds below the wordmark). The
// returned rows are all the same rune-width, padded with the extra shadow
// row/column, so callers can center against them directly.
func renderWordmark(word string) []string {
	height := len(bannerGlyphs[word[0]])
	width := 0
	for i, ch := range []byte(word) {
		if i > 0 {
			width++
		}
		width += len(bannerGlyphs[ch][0])
	}

	canvas := make([][]rune, height+1)
	for r := range canvas {
		canvas[r] = make([]rune, width+1)
		for c := range canvas[r] {
			canvas[r][c] = ' '
		}
	}

	paint := func(px rune, dr, dc int) {
		col := 0
		for i, ch := range []byte(word) {
			if i > 0 {
				col++
			}
			glyph := bannerGlyphs[ch]
			for r := 0; r < height; r++ {
				for c, on := range glyph[r] {
					if on == '#' {
						canvas[r+dr][col+c+dc] = px
					}
				}
			}
			col += len(glyph[0])
		}
	}

	paint('░', 1, 1) // shadow first, so the strokes painted next sit on top
	paint('█', 0, 0)

	rows := make([]string, len(canvas))
	for r, line := range canvas {
		rows[r] = string(line)
	}
	return rows
}

// printBanner writes tenken-cli's startup banner to w: the shadowed
// "TENKEN" wordmark, a 点検 (tenken) subtitle framed by thin rules, and
// the tagline/version/start-time info printed as plain centered lines
// below it, so an interactive run has a clear "this is what's about to
// happen" moment before the token prompt/menu appears. color controls
// whether the banner is styled -- see colorEnabled in main.go.
func printBanner(w io.Writer, startedAt time.Time, color bool) error {
	width := runewidth.StringWidth(wordmark[0])
	rule := strings.Repeat("─", width)
	subtitle := "点検 · inspection"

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

	// glyphColor colors the wordmark's solid strokes bold red (a nod to
	// the hinomaru/hanko red the subtitle's kanji evokes) and its drop
	// shadow dim gray, leaving spaces untouched.
	glyphColor := func(s string) string {
		if !color {
			return s
		}
		var b strings.Builder
		for _, r := range s {
			switch r {
			case '█':
				b.WriteString("\x1b[1;31m")
				b.WriteRune(r)
				b.WriteString("\x1b[0m")
			case '░':
				b.WriteString("\x1b[90m")
				b.WriteRune(r)
				b.WriteString("\x1b[0m")
			default:
				b.WriteRune(r)
			}
		}
		return b.String()
	}

	dim := func(s string) string {
		if !color {
			return s
		}
		return "\x1b[90m" + s + "\x1b[0m"
	}

	printf("\n")
	for _, l := range wordmark {
		printf("%s\n", glyphColor(l))
	}
	printf("%s\n", dim(rule))
	printf("%s\n", center(subtitle, width))
	printf("%s\n", dim(rule))
	printf("\n")
	for _, l := range info {
		printf("%s\n", center(l, width))
	}
	printf("\n")

	return err
}

// center pads s with leading/trailing spaces to width (measured in
// terminal display columns via go-runewidth, since the banner mixes
// single-width ASCII/box-drawing characters with double-width kanji),
// favoring an extra leading space over a trailing one when the padding is
// odd. s is left as-is (no truncation) if it's already at or beyond width.
func center(s string, width int) string {
	pad := width - runewidth.StringWidth(s)
	if pad <= 0 {
		return s
	}
	left := pad / 2
	right := pad - left
	return strings.Repeat(" ", left) + s + strings.Repeat(" ", right)
}
