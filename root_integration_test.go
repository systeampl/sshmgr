//go:build integration

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

const itPassword = "adm-Pa55-word"

// TestMain lets the test binary act as sshmgr with an in-memory keyring, so the
// tests run the real command line without touching the user's keyring.
func TestMain(m *testing.M) {
	if os.Getenv("SSHMGR_IT_CLI") == "1" {
		keyring.MockInit()
		_ = keyring.Set("sshmgr", "sbs-root", itPassword)
		_ = keyring.Set("sshmgr", "bad", "not-the-Pa55-word")
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func itConfig(t *testing.T) (env []string, dir string) {
	t.Helper()
	if os.Getenv("SSHMGR_IT_PORT") == "" {
		t.Skip("run integration/root/test.sh")
	}
	dir = t.TempDir()
	steps := func(key string) string {
		return fmt.Sprintf(`
    login_steps:
      - {command: "su - sbsadmin", expect: "assword", password_keyring: %s, timeout_ms: 6000}
      - {command: "sudo su -", expect: "assword", password_keyring: %s, timeout_ms: 6000}`, key, key)
	}
	base := fmt.Sprintf("\n    key: %s\n    auto_accept_host_key: true\n    login_steps_auto: false\n    session_log: true", os.Getenv("SSHMGR_IT_KEY"))
	cfg := "groups:\n" +
		"  sbs:" + base + "\n    root_exec: true" + steps("sbs-root") + "\n" +
		"  bad:" + base + "\n    root_exec: true" + steps("bad") + "\n" +
		"  missing:" + base + "\n    root_exec: true" + steps("nowhere") + "\n" +
		"  off:" + base + steps("sbs-root") + "\nhosts:\n"
	for alias, v := range map[string][2]string{
		"su": {"pawel", "sbs"}, "direct": {"sbsadmin", "sbs"}, "bad": {"pawel", "bad"},
		"badsudo": {"sbsadmin", "bad"}, "missing": {"pawel", "missing"}, "off": {"pawel", "off"},
	} {
		cfg += fmt.Sprintf("  %s: {host: 127.0.0.1, port: %s, user: %s, groups: [%s]}\n", alias, os.Getenv("SSHMGR_IT_PORT"), v[0], v[1])
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return append(os.Environ(), "SSHMGR_IT_CLI=1", "SSHMGR_CONFIG="+dir+"/config.yaml", "SSHMGR_STATE="+dir+"/state.yaml",
		"SSHMGR_KNOWN_HOSTS="+dir+"/known_hosts", "SSHMGR_SESSION_DIR="+dir+"/sessions", "XDG_STATE_HOME="+dir+"/xdg", "TERM=xterm"), dir
}

// noSecrets fails when a password is in the output or in any file sshmgr wrote.
func noSecrets(t *testing.T, dir string, outputs ...string) {
	t.Helper()
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			outputs = append(outputs, p+": "+string(b))
		}
		return nil
	})
	for _, o := range outputs {
		if strings.Contains(o, "Pa55") {
			t.Errorf("a password is visible in %.300q", o)
		}
	}
}

func TestIntegrationRoot(t *testing.T) {
	env, dir := itConfig(t)
	for _, tc := range []struct {
		name   string
		args   []string
		out    string
		code   int
		stderr string
	}{
		{"su and sudo", []string{"connect", "su", "--root", "id -u"}, "0\n", 0, "sudo su -"},
		{"skips su", []string{"connect", "direct", "--root", "id -un; echo $HOME"}, "root\n/root\n", 0, "skipping: su - sbsadmin"},
		{"short form", []string{"direct", "--root", "echo $((40+2))"}, "42\n", 0, ""},
		{"exit code", []string{"connect", "direct", "--root", "echo x; exit 37"}, "x\n", 37, ""},
		{"no tty", []string{"connect", "direct", "--root", "test -t 1 && echo tty; printf 'no newline'"}, "no newline", 0, ""},
		{"special characters", []string{"connect", "direct", "--root", "printf '%s\n' \"a!b\" 'c\td'\necho 'zażółć 100%'"}, "a!b\nc\td\nzażółć 100%\n", 0, ""},
		{"long output", []string{"connect", "direct", "--root", "seq 1 30000 | sha256sum; seq 1 30000 | tail -1"}, "", 0, ""},
		{"wrong su password", []string{"connect", "bad", "--root", "touch /tmp/must-not-exist; id"}, "", 1, "not run"},
		{"wrong sudo password", []string{"connect", "badsudo", "--root", "touch /tmp/must-not-exist; id"}, "", 1, "not run"},
		{"no keyring entry", []string{"connect", "missing", "--root", "touch /tmp/must-not-exist"}, "", 1, "nowhere"},
		{"root_exec off", []string{"connect", "off", "--root", "touch /tmp/must-not-exist"}, "", 1, "root_exec"},
		{"exec off", []string{"exec", "--host", "direct,off", "--root", "touch /tmp/must-not-exist"}, "", 1, "nothing was run"},
		{"exec dry run", []string{"exec", "--host", "direct,su", "--root", "--dry-run", "touch /tmp/must-not-exist"}, "direct\n  su", 0, "as root"},
		{"exec json", []string{"exec", "--host", "direct,su", "--root", "--json", "id -u; exit 3"}, `"output": "0\n"`, 1, ""},
		{"exec", []string{"exec", "--host", "direct,su", "--root", "id -u"}, "", 0, "2 ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(os.Args[0], tc.args...)
			cmd.Env, cmd.Stdout, cmd.Stderr = env, &stdout, &stderr
			_ = cmd.Run()
			if got := cmd.ProcessState.ExitCode(); got != tc.code {
				t.Errorf("exit %d, want %d", got, tc.code)
			}
			switch {
			case tc.name == "long output":
				sum, _ := exec.Command("sh", "-c", "seq 1 30000 | sha256sum; seq 1 30000 | tail -1").Output()
				if stdout.String() != string(sum) {
					t.Errorf("out %q", stdout.String())
				}
			case tc.args[0] == "exec":
				if !strings.Contains(stdout.String(), tc.out) {
					t.Errorf("out %q", stdout.String())
				}
			case stdout.String() != tc.out:
				t.Errorf("out %q, want %q", stdout.String(), tc.out)
			}
			if !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stderr %q has no %q", stderr.String(), tc.stderr)
			}
			noSecrets(t, dir, stdout.String(), stderr.String())
		})
	}
	t.Cleanup(func() {
		if exec.Command("docker", "exec", os.Getenv("SSHMGR_IT_CONTAINER"), "test", "-e", "/tmp/must-not-exist").Run() == nil {
			t.Error("a refused command was run")
		}
		cmd := exec.Command(os.Args[0], "history", "logins")
		cmd.Env = env
		out, _ := cmd.Output()
		if !strings.Contains(string(out), "root=true sha256:") || strings.Contains(string(out), "id -u") {
			t.Errorf("history: %s", out)
		}
		noSecrets(t, dir, string(out))
	})
}

// A large output must arrive complete.
func TestIntegrationRootLargeOutput(t *testing.T) {
	env, _ := itConfig(t)
	cmd := exec.Command(os.Args[0], "connect", "direct", "--root", "seq 1 200000")
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(out, []byte("\n")); n != 200000 || !bytes.HasSuffix(out, []byte("\n200000\n")) {
		t.Fatalf("%d lines, end %q", n, out[max(0, len(out)-20):])
	}
}

// The command may hold a token, so it must not stay in root's shell history,
// also when the shell appends to the file after every command.
func TestIntegrationRootLeavesNoShellHistory(t *testing.T) {
	env, _ := itConfig(t)
	container := os.Getenv("SSHMGR_IT_CONTAINER")
	setup := `printf 'PROMPT_COMMAND="history -a"\n' >> /root/.bashrc; echo kept >> /root/.bash_history`
	if out, err := exec.Command("docker", "exec", container, "sh", "-c", setup).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, command := range []string{"TOKEN=hist0ry true", "true\nTOKEN=hist0ry true"} {
		cmd := exec.Command(os.Args[0], "connect", "direct", "--root", command)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	out, err := exec.Command("docker", "exec", container, "cat", "/root/.bash_history").Output()
	if err != nil {
		t.Fatal(err)
	}
	if h := string(out); !strings.Contains(h, "kept") || strings.Contains(h, "hist0ry") || strings.Contains(h, "eval") {
		t.Errorf("root's history: %q", h)
	}
}

type itBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *itBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *itBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// The `~r` hotkey still works in an interactive session, on both kinds of host.
func TestIntegrationRootHotkey(t *testing.T) {
	env, dir := itConfig(t)
	for _, alias := range []string{"su", "direct"} {
		t.Run(alias, func(t *testing.T) {
			var out itBuffer
			cmd := exec.Command(os.Args[0], "connect", alias)
			cmd.Env, cmd.Stdout, cmd.Stderr = env, &out, &out
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			waitFor := func(text string) {
				t.Helper()
				for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
					if strings.Contains(out.String(), text) {
						return
					}
				}
				t.Fatalf("no %q in %q", text, out.String())
			}
			waitFor("$ ")
			_, _ = io.WriteString(stdin, "~r")
			waitFor("root@")
			time.Sleep(300 * time.Millisecond)
			_, _ = io.WriteString(stdin, "echo uid=$(id -u)\n")
			waitFor("uid=0")
			if skipped := strings.Contains(out.String(), "skipping: su - sbsadmin"); skipped != (alias == "direct") {
				t.Errorf("skipped su: %v", skipped)
			}
			noSecrets(t, dir, out.String())
		})
	}
}

// proxy_reuse: the second connect logs in on the jump host no more.
func TestIntegrationRootProxyReuse(t *testing.T) {
	for _, tc := range []struct {
		reuse  string
		logins int
	}{{"", 2}, {"proxy_reuse: 20s, ", 1}} {
		env, dir := itConfig(t)
		run, err := os.MkdirTemp("/tmp", "sm") // t.TempDir is too long for a socket
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(run) })
		port, key, container := os.Getenv("SSHMGR_IT_PORT"), os.Getenv("SSHMGR_IT_KEY"), os.Getenv("SSHMGR_IT_CONTAINER")
		proxy := fmt.Sprintf("ssh -F /dev/null -i %s -p %s -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -W %%h:%%p pawel@127.0.0.1", key, port)
		f, err := os.OpenFile(dir+"/config.yaml", os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(f, "  far: {host: localhost, port: 22, user: sbsadmin, groups: [sbs], %sproxy_command: %q}\n", tc.reuse, proxy)
		_ = f.Close()
		logins := func() int {
			out, _ := exec.Command("docker", "logs", container).CombinedOutput()
			return strings.Count(string(out), "Accepted publickey for pawel")
		}
		before := logins()
		for range 2 {
			cmd := exec.Command(os.Args[0], "connect", "far", "--root", "id -u")
			cmd.Env = append(env, "XDG_RUNTIME_DIR="+run)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if out, err := cmd.Output(); err != nil || string(out) != "0\n" {
				t.Fatalf("reuse %q: %q %v %s", tc.reuse, out, err, stderr.String())
			}
		}
		if got := logins() - before; got != tc.logins {
			t.Errorf("reuse %q: %d logins on the jump host, want %d", tc.reuse, got, tc.logins)
		}
		sockets, _ := filepath.Glob(run + "/sshmgr/cm-*")
		for _, s := range sockets {
			_ = exec.Command("ssh", "-F", "/dev/null", "-O", "exit", "-o", "ControlPath="+s, "x").Run()
		}
	}
}
