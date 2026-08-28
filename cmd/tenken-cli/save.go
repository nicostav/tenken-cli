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
// from the org and run start time rather than user-chosen -- GitHub
// org/user names are already filesystem-safe (alphanumeric and hyphens
// only), so no sanitization is needed, and there's nothing to prompt for
// beyond yes/no.
func promptSaveReport(rpt report.Report, startedAt time.Time) error {
	save := true
	if err := huh.NewConfirm().
		Title("Save the JSON report to a file?").
		Affirmative("Yes").
		Negative("No").
		Value(&save).
		WithTheme(tenkenTheme()).
		Run(); err != nil {
		return fmt.Errorf("prompt to save report: %w", err)
	}

	if !save {
		return nil
	}

	filename := fmt.Sprintf("tenken-%s-%s.json", rpt.RunMetadata.Org, startedAt.Format("20060102-150405"))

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
