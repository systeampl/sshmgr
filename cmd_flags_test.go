package main

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestParseMixed(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		positional []string
		dryRun     bool
		group      string
	}{
		{[]string{"file", "--dry-run"}, []string{"file"}, true, ""},
		{[]string{"--dry-run", "file"}, []string{"file"}, true, ""},
		{[]string{"file", "--group", "web", "--dry-run"}, []string{"file"}, true, "web"},
		{[]string{"--group", "web", "a", "b", "--dry-run"}, []string{"a", "b"}, true, "web"},
		{[]string{"a", "--", "--dry-run", "b"}, []string{"a", "--dry-run", "b"}, false, ""},
		{nil, nil, false, ""},
	} {
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		dryRun := fs.Bool("dry-run", false, "")
		group := fs.String("group", "", "")
		got := parseMixed(fs, tc.args)
		if !reflect.DeepEqual(got, tc.positional) || *dryRun != tc.dryRun || *group != tc.group {
			t.Errorf("%v: positional %v, dry-run %v, group %q", tc.args, got, *dryRun, *group)
		}
	}
}

func TestImportDryRunAfterFileWritesNothing(t *testing.T) {
	dir := t.TempDir()
	cfg, src := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "ssh_config")
	before := "hosts:\n  a:\n    host: a.example\n"
	for name, text := range map[string]string{cfg: before, src: "Host b\n  HostName b.example\n"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SSHMGR_CONFIG", cfg)
	cmdImport([]string{"ssh-config", src, "--dry-run"})
	after, err := os.ReadFile(cfg)
	if err != nil || string(after) != before {
		t.Fatalf("the dry run changed the config (%v):\n%s", err, after)
	}
}

// A command that parses flags with fs.Parse(args) and never looks at the rest
// silently drops every flag after a stray word.
func TestNoCommandDropsFlagsAfterAPositional(t *testing.T) {
	files, _ := filepath.Glob("cmd_*.go")
	function := regexp.MustCompile(`(?ms)^func (\w+)\(.*?^}`)
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range function.FindAllStringSubmatch(string(source), -1) {
			body := m[0]
			if !strings.Contains(body, "fs.Parse(args") {
				continue
			}
			checked++
			if m[1] != "parseMixed" && !strings.Contains(body, "fs.Args()") && !strings.Contains(body, "fs.NArg()") {
				t.Errorf("%s: %s ignores positional arguments, use parseFlagsOnly or parseMixed", file, m[1])
			}
		}
	}
	if checked < 5 {
		t.Fatalf("only %d functions checked, the pattern no longer matches", checked)
	}
}
