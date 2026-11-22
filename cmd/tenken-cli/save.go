package main

import (
	"fmt"
	"os"
	"time"

	"github.com/charmbracelet/huh"

	"git.disroot.org/nicostav/tenken-cli/internal/report"
)

// promptSaveReport asks whether to save rpt as a JSON file in the current
// working directory, and writes it if confirmed. The filename is derived
// from the audited target and run start time rather than user-chosen --
// GitHub org/user/repo names are already filesystem-safe (alphanumeric and
// hyphens only), so no sanitization is needed, and there's nothing to
// prompt for beyond yes/no.
func promptSaveReport(rpt report.Report, startedAt time.Time) error {
	save := true
	// Value must be chained before Options -- see menu.go's package-level
	// comment on huh.Select's cursor/viewport seeding for why order matters
	// here specifically for a bool field.
	if err := huh.NewSelect[bool]().
		Title("Save the JSON report to a file?").
		Value(&save).
		Options(
			huh.NewOption("Yes", true),
			huh.NewOption("No", false),
		).
		WithTheme(tenkenTheme()).
		Run(); err != nil {
		return fmt.Errorf("prompt to save report: %w", err)
	}

	if !save {
		return nil
	}

	name := rpt.RunMetadata.Org
	if rpt.RunMetadata.Target == report.TargetRepo && rpt.RunMetadata.Repo != "" {
		name = rpt.RunMetadata.Org + "-" + rpt.RunMetadata.Repo
	}
	filename := fmt.Sprintf("tenken-%s-%s.json", name, startedAt.Format("20060102-150405"))

	f, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("create report file: %w", err)
	}

	writeErr := report.Write(f, rpt)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write report file: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close report file: %w", closeErr)
	}

	fmt.Fprintf(os.Stderr, "saved report to %s\n", filename)
	return nil
}
