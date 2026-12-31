package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/systeampl/sshmgr/internal/config"
)

func TestEditingAHostKeepsWhatItInherits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	text := `groups:
  g:
    port: 2222
    auto_duo_push: true
    auto_accept_host_key: true
hosts:
  a: {host: a.example, groups: [g]}
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHMGR_CONFIG", path)
	cfg, _, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	shown := shownInherited(cfg, "a", cfg.Hosts["a"])
	if shown != (inherited{2222, true, true}) {
		t.Fatalf("the form shows %+v", shown)
	}

	for name, now := range map[string]inherited{
		"nothing changed": {2222, true, true},
		"port changed":    {22, true, true},
		"duo switched":    {2222, false, true},
	} {
		next := cfg.Clone()
		h := next.Hosts["a"]
		shown.apply(&h, now)
		next.Hosts["a"] = h
		if got := shownInherited(next, "a", h); got != now {
			t.Errorf("%s: in force after saving %+v, want %+v", name, got, now)
		}
		if name == "nothing changed" && (h.Port != 0 || h.AutoDuoPush || h.AutoAcceptHostKey) {
			t.Errorf("an unchanged form wrote its own values: %+v", h)
		}
	}
	if fresh := shownInherited(cfg, "", config.HostConfig{}); fresh != (inherited{22, false, false}) {
		t.Errorf("a new host starts with %+v", fresh)
	}
}

// The form must not go back to writing these fields without asking what changed.
func TestHostFormWritesInheritedFieldsOnlyThroughApply(t *testing.T) {
	source, err := os.ReadFile("tui_hosts.go")
	if err != nil {
		t.Fatal(err)
	}
	form := string(source)[:strings.Index(string(source), "type inherited struct")]
	for _, direct := range []string{"newHost.Port =", "newHost.SetAuto"} {
		if strings.Contains(form, direct) {
			t.Errorf("openForm writes %q directly", direct)
		}
	}
}
