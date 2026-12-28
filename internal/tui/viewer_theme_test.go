package tui

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/systeampl/sshmgr/internal/exec"
	"github.com/systeampl/sshmgr/internal/theme"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestViewersKeepTheChosenTheme(t *testing.T) {
	t.Setenv("SSHMGR_THEME", "")
	before, styles := theme.Current, tview.Styles
	t.Cleanup(func() { theme.Current, tview.Styles = before, styles })
	theme.Set("catppuccin")
	applyTheme(nil)
	if theme.Current.Name != "catppuccin" {
		t.Fatalf("theme is now %q", theme.Current.Name)
	}
}

func TestDriftRowShowsItsLabel(t *testing.T) {
	g := exec.OutputGroup{Aliases: []string{"web"}, Label: "[red]4.8.0"}
	row := driftRowLine(g, 0, 0, func(g exec.OutputGroup, _ int) string { return g.Label })
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(60, 1)
	list := tview.NewList().ShowSecondaryText(false).AddItem(row, "", 0, nil)
	list.SetRect(0, 0, 60, 1)
	list.Draw(screen)
	screen.Show()
	cells, _, _ := screen.GetContents()
	var got strings.Builder
	for _, c := range cells {
		got.WriteString(string(c.Runes))
	}
	if !strings.HasPrefix(got.String(), "[baseline] [red]4.8.0") {
		t.Fatalf("drawn as %q", strings.TrimSpace(got.String()))
	}
}

// "[word]" in a list item or title is a colour tag for tview and disappears.
func TestBracketedLabelsAreEscaped(t *testing.T) {
	label := regexp.MustCompile(`Sprintf\("\s*\[[a-z]+\]`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if label.MatchString(line) && !strings.Contains(line, "tview.Escape(") {
				t.Errorf("%s:%d: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
