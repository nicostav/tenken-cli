package main

import (
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
)

// tenkenTheme returns a huh.Theme built on the basic ANSI palette, so
// every interactive prompt (the no-args menu, the save-report prompt)
// uses the same green/red/yellow scheme as report.PrintSummary's
// PASS/FAIL/UNKNOWN badges, instead of huh's default Charm theme, whose
// pink/fuchsia accent doesn't match anything else tenken-cli prints.
//
// Every prompt in the menu is a Select (including yes/no choices, which
// use a two-option Select rather than huh's button-style Confirm) so the
// whole menu shares one interaction model -- title, optional one-line
// hint, arrow-key list -- instead of switching chrome between field
// types. Green is reserved for the pickable/selected elements (selector,
// selected option); the title is bold with no color override, same as
// PrintSummary's plain-bold headers -- so a heading never reads as just
// another selectable option.
func tenkenTheme() *huh.Theme {
	t := huh.ThemeBase16()

	green := lipgloss.Color("2")

	t.Focused.Title = t.Focused.Title.Bold(true)
	t.Focused.SelectSelector = t.Focused.SelectSelector.Foreground(green)
	t.Focused.SelectedOption = t.Focused.SelectedOption.Foreground(green)
	t.Focused.SelectedPrefix = t.Focused.SelectedPrefix.Foreground(green)

	t.Group.Title = t.Focused.Title

	return t
}
