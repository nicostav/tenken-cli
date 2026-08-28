package main

import (
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
)

// tenkenTheme returns a huh.Theme built on the basic ANSI palette, so
// every interactive prompt (the no-args menu, the save-report confirm)
// uses the same green/red/yellow scheme as report.PrintSummary's
// PASS/FAIL/UNKNOWN badges, instead of huh's default Charm theme, whose
// pink/fuchsia accent doesn't match anything else tenken-cli prints.
//
// Green is reserved for the pickable/selected elements (selector, selected
// option, focused button); the title is bold with no color override, same
// as PrintSummary's plain-bold headers -- so a heading never reads as just
// another selectable option.
func tenkenTheme() *huh.Theme {
	t := huh.ThemeBase16()

	green := lipgloss.Color("2")
	black := lipgloss.Color("0")

	t.Focused.Title = t.Focused.Title.Bold(true)
	t.Focused.SelectSelector = t.Focused.SelectSelector.Foreground(green)
	t.Focused.SelectedOption = t.Focused.SelectedOption.Foreground(green)
	t.Focused.SelectedPrefix = t.Focused.SelectedPrefix.Foreground(green)
	t.Focused.FocusedButton = t.Focused.FocusedButton.Foreground(black).Background(green)

	t.Group.Title = t.Focused.Title

	return t
}
