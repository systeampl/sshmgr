package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/systeampl/sshmgr/internal/config"
	"github.com/systeampl/sshmgr/internal/lint"
	"github.com/systeampl/sshmgr/internal/sshc"
)

func TestParseConnectArgs(t *testing.T) {
	for in, want := range map[string]connectArgs{
		"web":                       {alias: "web"},
		"web uptime -p":             {alias: "web", command: "uptime -p"},
		"-t web top":                {alias: "web", command: "top", forceTTY: true},
		"web --root postconf -n":    {alias: "web", command: "postconf -n", root: true},
		"--root web id":             {alias: "web", command: "id", root: true},
		"web grep --root /etc":      {alias: "web", command: "grep --root /etc"},
		"web -t":                    {alias: "web", command: "-t"},
		"web --root":                {alias: "web", root: true},
		"web --root ls -t --root x": {alias: "web", command: "ls -t --root x", root: true},
	} {
		if got := parseConnectArgs(strings.Fields(in)); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %+v, want %+v", in, got, want)
		}
	}
}

func TestCheckRootFleet(t *testing.T) {
	on := true
	cfg := &config.Config{Groups: map[string]config.GroupDefaults{"g": {User: "root", RootExec: &on}}, Hosts: map[string]config.HostConfig{}}
	var six []string
	for _, a := range []string{"a", "b", "c", "d", "e", "f"} {
		cfg.Hosts[a] = config.HostConfig{Host: a, Groups: []string{"g"}}
		six = append(six, a)
	}
	off := false
	cfg.Hosts["no"] = config.HostConfig{Host: "no", Groups: []string{"g"}, RootExec: &off}
	if err := checkRootFleet(cfg, six[:5], false); err != nil {
		t.Errorf("5 hosts: %v", err)
	}
	if err := checkRootFleet(cfg, six, false); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("6 hosts without --yes: %v", err)
	}
	if err := checkRootFleet(cfg, six, true); err != nil {
		t.Errorf("6 hosts with --yes: %v", err)
	}
	if err := checkRootFleet(cfg, []string{"a", "no"}, true); err == nil || !strings.Contains(err.Error(), "no: ") {
		t.Errorf("a host with root_exec: false must stop the run: %v", err)
	}
}

func TestRootHistoryKeepsOnlyTheHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	state := filepath.Join(t.TempDir(), "state.yaml")
	t.Setenv("SSHMGR_CONFIG", path)
	t.Setenv("SSHMGR_STATE", state)
	if err := os.WriteFile(path, []byte("hosts:\n  web:\n    host: h\n    root_exec: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const command = "mysql -e 'private text'"
	if err := config.RecordRootCommand(path, "web", sshc.CommandHash(command), time.Now()); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	e := cfg.LoginHistory[0]
	if !e.Root || e.Alias != "web" || e.When == "" || e.CommandHash != sshc.CommandHash(command) {
		t.Fatalf("entry %+v", e)
	}
	raw, _ := os.ReadFile(state)
	if strings.Contains(string(raw), "private") {
		t.Fatal("the command text is in the history")
	}
}

func TestLintRootExec(t *testing.T) {
	on := true
	step := config.LoginStep{Command: "sudo su -", Expect: "assword"}
	good := step
	good.PasswordKeyring = "k"
	cfg := &config.Config{Hosts: map[string]config.HostConfig{
		"good":  {Host: "h", User: "u", Port: 22, RootExec: &on, LoginSteps: []config.LoginStep{good}},
		"steps": {Host: "h", User: "u", Port: 22, RootExec: &on},
		"pass":  {Host: "h", User: "u", Port: 22, RootExec: &on, LoginSteps: []config.LoginStep{step}},
		"ext":   {Host: "h", User: "u", Port: 22, RootExec: &on, External: true},
	}}
	seen := map[string]bool{}
	for _, f := range lint.Run(cfg) {
		if strings.Contains(f.Message, "root_exec") {
			seen[f.Scope] = true
		}
	}
	if want := map[string]bool{"steps": true, "pass": true, "ext": true}; !reflect.DeepEqual(seen, want) {
		t.Fatalf("findings for %v, want %v", seen, want)
	}
}
