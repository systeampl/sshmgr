package sshc

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/systeampl/sshmgr/internal/config"

	"github.com/zalando/go-keyring"
)

const testNonce = "0123456789abcdef"

// runStream feeds terminal output in pieces of n bytes.
func runStream(t *testing.T, in string, n int) (string, int, error) {
	t.Helper()
	var out bytes.Buffer
	s := newRootStream(&out, testNonce)
	for i := 0; i < len(in); i += n {
		if _, err := s.Write([]byte(in[i:min(i+n, len(in))])); err != nil {
			t.Fatal(err)
		}
	}
	s.close()
	code, err := s.waitExit()
	return out.String(), code, err
}

func TestRootStream(t *testing.T) {
	begin, end := marker("BEGIN", testNonce), marker("END", testNonce)
	for name, tc := range map[string]struct {
		in, out string
		code    int
		fails   bool
	}{
		"plain":            {in: "motd\nroot@h:~# \n" + begin + "\nhello\n\n" + end + ":0\nroot@h:~# ", out: "hello\n"},
		"no last newline":  {in: "\n" + begin + "\nhello\n" + end + ":0\n", out: "hello"},
		"empty":            {in: "\n" + begin + "\n\n" + end + ":3\n", code: 3},
		"crlf":             {in: "\r\n" + begin + "\r\na\r\nb\r\n\r\n" + end + ":255\r\n", out: "a\r\nb\r\n", code: 255},
		"foreign marker":   {in: "\n" + begin + "\n__SSHMGR_END_ffff:0\n__SSHMGR_END_\n\n" + end + ":7\n", out: "__SSHMGR_END_ffff:0\n__SSHMGR_END_\n", code: 7},
		"blank lines":      {in: "\n" + begin + "\n\n\n\n\n" + end + ":0\n", out: "\n\n\n"},
		"no end":           {in: "\n" + begin + "\npartial\n", out: "partial\n", fails: true},
		"end cut":          {in: "\n" + begin + "\nx\n" + end + ":1", fails: true, out: "x\n" + end + ":1"},
		"no begin":         {in: "Sorry, try again.\n", fails: true},
		"exit not numeric": {in: "\n" + begin + "\nx\n" + end + ":%d\n", fails: true},
	} {
		for _, n := range []int{1, 2, 7, 4096} {
			out, code, err := runStream(t, tc.in, n)
			if (err != nil) != tc.fails {
				t.Errorf("%s/%d: err = %v", name, n, err)
			}
			if err == nil && code != tc.code {
				t.Errorf("%s/%d: code %d, want %d", name, n, code, tc.code)
			}
			if out != tc.out && name != "exit not numeric" {
				t.Errorf("%s/%d: out %q, want %q", name, n, out, tc.out)
			}
		}
	}
}

// Output must not wait for the end of the command.
func TestRootStreamIsLive(t *testing.T) {
	var out bytes.Buffer
	s := newRootStream(&out, testNonce)
	_, _ = io.WriteString(s, "\n"+marker("BEGIN", testNonce)+"\nstep 1 done")
	if out.String() != "step 1 done" {
		t.Fatalf("held back: %q", out.String())
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestRootStreamReportsOutputError(t *testing.T) {
	s := newRootStream(brokenWriter{}, testNonce)
	_, _ = io.WriteString(s, "\n"+marker("BEGIN", testNonce)+"\nx\n"+marker("END", testNonce)+":0\n")
	if _, err := s.waitExit(); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("err = %v", err)
	}
}

// The typed lines go through a real shell; an echo of them must not count.
func TestRootCommandLinesInShell(t *testing.T) {
	long := "printf '%s' " + strings.Repeat("abcdefghij", 700)
	for _, shell := range []string{"sh", "bash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		for name, tc := range map[string]struct {
			cmd, out string
			code     int
		}{
			"simple":      {cmd: "echo hi", out: "hi\n"},
			"exit":        {cmd: "echo a; exit 42; echo b", out: "a\n", code: 42},
			"false":       {cmd: "false", code: 1},
			"quotes":      {cmd: `echo "it's" 'a "b"' $((1+1))`, out: "it's a \"b\" 2\n"},
			"stderr":      {cmd: "echo err >&2", out: "err\n"},
			"stdin empty": {cmd: "cat; echo done", out: "done\n"},
			"multi line":  {cmd: "for i in 1 2; do\n\techo \"$i%\"\ndone\nexit 5", out: "1%\n2%\n", code: 5},
			"utf8":        {cmd: "echo 'zażółć \\n 100%'", out: "", code: 0},
			"syntax":      {cmd: "if", code: 2},
			"long":        {cmd: long, out: strings.Repeat("abcdefghij", 700)},
			"backslash":   {cmd: `printf '%s\n' 'a\tb'`, out: "a\\tb\n"},
		} {
			lines := rootCommandLines(tc.cmd, testNonce)
			for _, line := range lines {
				if len(line) > maxTypedLine+300 {
					t.Errorf("%s: line of %d bytes", name, len(line))
				}
			}
			typed := strings.Join(lines, "")
			c := exec.Command(shell)
			c.Stdin = strings.NewReader(typed)
			raw, _ := c.Output()
			out, code, err := runStream(t, typed+string(raw), 64)
			if err != nil {
				t.Errorf("%s %s: %v (raw %q)", shell, name, err, raw)
				continue
			}
			switch name {
			case "utf8":
				if !strings.HasPrefix(out, "zażółć ") || !strings.HasSuffix(out, "100%\n") {
					t.Errorf("%s utf8: %q", shell, out)
				}
			case "syntax":
				if code == 0 {
					t.Errorf("%s syntax: exit 0", shell)
				}
			default:
				if out != tc.out || code != tc.code {
					t.Errorf("%s %s: got %q/%d, want %q/%d", shell, name, out, code, tc.out, tc.code)
				}
			}
		}
	}
}

func TestNeededSteps(t *testing.T) {
	steps := []config.LoginStep{{Command: "su - sbsadmin"}, {Command: "sudo su -"}}
	for user, want := range map[string]int{"sbsadmin": 1, "pawel": 2, "": 2, "sbs": 2} {
		if got := neededSteps(steps, user); len(got) != want {
			t.Errorf("user %q: %d steps, want %d", user, len(got), want)
		}
	}
	for command, want := range map[string]string{
		"su - admin": "admin", "su admin": "admin", "su -l admin": "admin", "su --login admin": "admin",
		"su -": "", "su": "", "sudo su - admin": "", "su - admin -c id": "", "su - -x": "",
	} {
		if got := suTarget(command); got != want {
			t.Errorf("%q: %q, want %q", command, got, want)
		}
	}
	// Only the start of the chain runs as the login user.
	later := []config.LoginStep{{Command: "sudo su -"}, {Command: "su - admin"}}
	if got := neededSteps(later, "admin"); len(got) != 2 {
		t.Errorf("a later su was dropped: %+v", got)
	}
}

func rootHost(on bool) config.HostConfig {
	return config.HostConfig{User: "pawel", RootExec: &on, LoginSteps: []config.LoginStep{
		{Command: "su - admin", Expect: "assword", PasswordKeyring: "adm"},
	}}
}

func TestCheckRoot(t *testing.T) {
	keyring.MockInit()
	const password = "s3cr3t-value"
	if err := CheckRoot(rootHost(true)); err == nil || !strings.Contains(err.Error(), "adm") {
		t.Fatalf("missing keyring entry: %v", err)
	}
	if err := keyring.Set("sshmgr", "adm", password); err != nil {
		t.Fatal(err)
	}
	if err := CheckRoot(rootHost(true)); err != nil {
		t.Fatalf("valid host refused: %v", err)
	}
	for name, change := range map[string]func(*config.HostConfig){
		"off":        func(h *config.HostConfig) { h.RootExec = rootHost(false).RootExec },
		"unset":      func(h *config.HostConfig) { h.RootExec = nil },
		"external":   func(h *config.HostConfig) { h.External = true },
		"no steps":   func(h *config.HostConfig) { h.LoginSteps = nil },
		"plain text": func(h *config.HostConfig) { h.LoginSteps[0].Response = password },
		"env":        func(h *config.HostConfig) { h.LoginSteps[0].PasswordEnv = "X" },
		"no source":  func(h *config.HostConfig) { h.LoginSteps[0].PasswordKeyring = "" },
	} {
		h := rootHost(true)
		change(&h)
		err := CheckRoot(h)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), password) {
			t.Errorf("%s: the error shows the password", name)
		}
	}
	root := rootHost(true)
	root.User, root.LoginSteps = "root", nil
	if err := CheckRoot(root); err != nil {
		t.Errorf("root login refused: %v", err)
	}
}

// A wrong password must end the chain: nothing else may be typed.
func TestEscalateOnPTYWaitsAfterTheLastStep(t *testing.T) {
	keyring.MockInit()
	_ = keyring.Set("sshmgr", "adm", "wrong-one")
	insp := newExpectInspector(io.Discard)
	var typed syncBuffer
	var notes syncBuffer
	h := rootHost(true)
	h.LoginSteps[0].TimeoutMS = 500
	done := make(chan error, 1)
	go func() {
		done <- escalateOnPTY(h.LoginSteps, h, &typed, insp, 100*time.Millisecond, true, func(s string) { _, _ = io.WriteString(&notes, s) })
	}()
	waitUntil(t, time.Second, func() bool { return strings.Contains(typed.String(), "su - admin") })
	_, _ = insp.Write([]byte("Password: "))
	waitUntil(t, time.Second, func() bool { return strings.Contains(typed.String(), "wrong-one") })
	_, _ = insp.Write([]byte("\r\nSorry, try again.\r\nPassword: "))
	err := <-done
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error()+notes.String(), "wrong-one") {
		t.Fatalf("password shown: %v %s", err, notes.String())
	}
	if typed.String() != "su - admin\nwrong-one\n" {
		t.Fatalf("typed %q", typed.String())
	}
}

// The hotkey uses the same chain, including the skipped su.
func TestHotkeySkipsNeedlessSu(t *testing.T) {
	keyring.MockInit()
	_ = keyring.Set("sshmgr", "adm", "pw")
	insp := newExpectInspector(io.Discard)
	var typed syncBuffer
	h := config.HostConfig{User: "admin", LoginSteps: []config.LoginStep{
		{Command: "su - admin", Expect: "assword", PasswordKeyring: "adm"},
		{Command: "sudo su -", Expect: "assword", PasswordKeyring: "adm"},
	}}
	done := make(chan struct{})
	go func() {
		escalateStdinPump(&typed, strings.NewReader("~r"), '~', h.LoginSteps, h, insp, nil)
		close(done)
	}()
	waitUntil(t, time.Second, func() bool { return strings.Contains(typed.String(), "sudo su -") })
	_, _ = insp.Write([]byte("[sudo] password for admin: "))
	<-done
	if typed.String() != "sudo su -\npw\n" {
		t.Fatalf("typed %q", typed.String())
	}
}
