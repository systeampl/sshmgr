package tui

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestEscPressesCancelOrBack(t *testing.T) {
	for _, label := range []string{"Cancel", "Back"} {
		ran, cancelled := 0, 0
		form := tview.NewForm().AddInputField("name", "", 10, nil, nil).
			AddButton("Run", func() { ran++ }).
			AddButton(label, func() { cancelled++ })
		centered(form, 40, 10)
		form.Focus(func(p tview.Primitive) { p.Focus(nil) })
		form.InputHandler()(tcell.NewEventKey(tcell.KeyEsc, 0, tcell.ModNone), func(tview.Primitive) {})
		if ran != 0 || cancelled != 1 {
			t.Errorf("%s: run pressed %d times, cancel %d", label, ran, cancelled)
		}
	}
}

// Every form needs a way out with Esc: shown through centered(), which wires
// it, and with a button named Cancel or Back for it to press.
func TestEveryFormCanBeLeftWithEsc(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	function := regexp.MustCompile(`(?ms)^func [^\n]*?(\w+)\([^\n]*\{\n.*?^}`)
	forms := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range function.FindAllStringSubmatch(string(source), -1) {
			if !strings.Contains(m[0], "tview.NewForm()") {
				continue
			}
			forms++
			if !strings.Contains(m[0], `AddButton("Cancel"`) && !strings.Contains(m[0], `AddButton("Back"`) {
				t.Errorf("%s: %s has no Cancel or Back button", file, m[1])
			}
			if !strings.Contains(m[0], "centered(form") && !strings.Contains(m[0], "UtilityForm(") {
				t.Errorf("%s: %s is not shown through centered()", file, m[1])
			}
		}
	}
	if forms < 35 {
		t.Fatalf("only %d forms found, the pattern no longer matches", forms)
	}
}

func TestPanelKeepsTheCursorOnReload(t *testing.T) {
	entries := func(names ...string) (out []fileEntry) {
		for _, n := range names {
			out = append(out, fileEntry{name: n})
		}
		return out
	}
	p := &panel{table: tview.NewTable().SetSelectable(true, false)}
	selected := func() string { e, _ := p.selectedEntry(); return e.name }

	p.show("/a", entries("..", "one", "two", "three"))
	p.table.Select(3, 0)
	for _, step := range []struct {
		path    string
		entries []fileEntry
		want    string
	}{
		{"/a", entries("..", "new", "one", "two", "three"), "two"},
		{"/a", entries("..", "new", "one", "three"), "three"},
		{"/a", entries("..", "new"), "new"},
		{"/b", entries("..", "x", "new"), ".."},
	} {
		if p.show(step.path, step.entries); selected() != step.want {
			t.Errorf("%s %v: cursor on %q, want %q", step.path, step.entries, selected(), step.want)
		}
	}
}

func TestSyncTextNamesSourceFirstAndStaysShort(t *testing.T) {
	text := syncText("/remote", "/home/me", make([]syncEntry, 60))
	if !strings.HasPrefix(text, "Sync /remote → /home/me\n60 entries") {
		t.Errorf("wrong heading: %q", text)
	}
	if lines := strings.Count(text, "\n"); lines > 16 || !strings.Contains(text, "and 50 more") {
		t.Errorf("%d lines:\n%s", lines, text)
	}
}

func TestDialogFitsTheTerminal(t *testing.T) {
	for _, tc := range [][4]int{{80, 24, 76, 24}, {118, 50, 76, 32}, {40, 10, 40, 10}} {
		box := tview.NewBox()
		centered(box, 76, 32).SetRect(0, 0, tc[0], tc[1])
		x, y, w, h := box.GetRect()
		if w != tc[2] || h != tc[3] || x != (tc[0]-w)/2 || y != (tc[1]-h)/2 {
			t.Errorf("%dx%d: dialog at %d,%d size %dx%d", tc[0], tc[1], x, y, w, h)
		}
	}
}
