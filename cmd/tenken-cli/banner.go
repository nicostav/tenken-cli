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

// wordmark is "TENKEN" rendered from bannerGlyphs, one row per line, each
// line the same rune-width -- see printBanner for how it's centered
// against the info lines printed below it.
var wordmark = renderWordmark("TENKEN")

// bannerGlyphs holds the T/E/N/K letterforms from "ANSI Shadow", a
// long-standing public-domain FIGlet font (author unlisted upstream;
// bundled under the MIT-licensed patorjk/figlet.js, which many CLI tools'
// startup banners use directly -- see
// https://github.com/patorjk/figlet.js/blob/main/fonts/ANSI%20Shadow.flf).
// Its double-line box-drawing strokes read as crisp geometric characters
// with a built-in sense of depth, closer to the seal-stamp/geometric
// feel a name meaning "inspection" calls for than a plain solid block
// font. Each entry is 7 rows tall; rows within one letter share a width,
// but width varies letter to letter, matching the upstream font exactly.
// Add letters here (from the same .flf) if the wordmark text ever
// changes.
var bannerGlyphs = map[byte][]string{
	'T': {
		"████████╗",
		"╚══██╔══╝",
		"   ██║   ",
		"   ██║   ",
		"   ██║   ",
		"   ╚═╝   ",
		"         ",
	},
	'E': {
		"███████╗",
		"██╔════╝",
		"█████╗  ",
		"██╔══╝  ",
		"███████╗",
		"╚══════╝",
		"        ",
	},
	'N': {
		"███╗   ██╗",
		"████╗  ██║",
		"██╔██╗ ██║",
		"██║╚██╗██║",
		"██║ ╚████║",
		"╚═╝  ╚═══╝",
		"          ",
	},
	'K': {
		"██╗  ██╗",
		"██║ ██╔╝",
		"█████╔╝ ",
		"██╔═██╗ ",
		"██║  ██╗",
		"╚═╝  ╚═╝",
		"        ",
	},
}

// renderWordmark lays out word's letters side by side (one space between
// glyphs) using bannerGlyphs. Letters are variable-width in this font, so
// rows are built by concatenating each letter's already-complete row
// string rather than a fixed-width per-column copy.
func renderWordmark(word string) []string {
	height := len(bannerGlyphs[word[0]])
	rows := make([]string, height)
	for i, ch := range []byte(word) {
		glyph := bannerGlyphs[ch]
		for r := 0; r < height; r++ {
			if i > 0 {
				rows[r] += " "
			}
			rows[r] += glyph[r]
		}
	}
	return rows
}

// printBanner writes tenken-cli's startup banner to w: the "TENKEN"
// wordmark, a subtitle framed by thin rules, and the tagline/version/
// start-time info printed as plain centered lines below it, so an
// interactive run has a clear "this is what's about to happen" moment
// before the token prompt/menu appears. color controls whether the
// wordmark/rules are styled -- see colorEnabled in main.go.
//
// The subtitle is kept ASCII-only on purpose: tenken is named after 点検
// (Japanese for "inspection"), but printing the kanji directly depends on
// the terminal having a CJK-capable font, which isn't guaranteed across
// the range of terminals this tool runs in across customer engagements --
// it renders as placeholder boxes without one. "settings - inspection"
// describes what the tool actually does without needing the kanji or
// repeating the wordmark above it.
func printBanner(w io.Writer, startedAt time.Time, color bool) error {
	width := runewidth.StringWidth(wordmark[0])
	rule := strings.Repeat("─", width)
	subtitle := "settings - inspection"

	info := []string{
		"CI/CD security audit for Git platforms",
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

	wrap := func(s, ansiCode string) string {
		if !color {
			return s
		}
		return ansiCode + s + "\x1b[0m"
	}

	printf("\n")
	for _, l := range wordmark {
		printf("%s\n", wrap(l, "\x1b[1;31m"))
	}
	printf("%s\n", wrap(rule, "\x1b[90m"))
	printf("%s\n", center(subtitle, width))
	printf("%s\n", wrap(rule, "\x1b[90m"))
	printf("\n")
	for _, l := range info {
		printf("%s\n", center(l, width))
	}
	printf("\n")

	return err
}

// center pads s with leading/trailing spaces to width (measured in
// terminal display columns via go-runewidth rather than len()'s raw byte
// count, since the wordmark is built from multi-byte box-drawing
// characters), favoring an extra leading space over a trailing one when
// the padding is odd. s is left as-is (no truncation) if it's already at
// or beyond width.
func center(s string, width int) string {
	pad := width - runewidth.StringWidth(s)
	if pad <= 0 {
		return s
	}
	left := pad / 2
	right := pad - left
	return strings.Repeat(" ", left) + s + strings.Repeat(" ", right)
}
