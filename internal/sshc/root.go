package sshc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/systeampl/sshmgr/internal/config"
	"github.com/systeampl/sshmgr/internal/secret"

	"golang.org/x/crypto/ssh"
)

// root.go runs one command as root without a terminal: it opens a shell, uses
// the same escalation as the `~r` hotkey (escalateOnPTY) and then reads the
// command's output and exit code from between two markers.

const (
	// rootShellTimeout limits the wait for the login shell and for our own
	// setup line. The escalation itself uses the timeouts of the login_steps.
	rootShellTimeout = 30 * time.Second
	// rootLogoutTimeout limits the wait for the shells to close at the end.
	rootLogoutTimeout = 3 * time.Second
)

// CheckRoot reports why --root cannot be used on h, or nil. It reads every
// password the chain needs, so a missing one is found before anything connects.
func CheckRoot(h config.HostConfig) error {
	if h.RootExec == nil || !*h.RootExec {
		return errors.New("--root is not enabled, set `root_exec: true` on the host or its group")
	}
	if h.External {
		return errors.New("--root is not supported for external hosts")
	}
	if len(h.LoginSteps) == 0 && h.User != "root" {
		return errors.New("--root needs login_steps, this host has none")
	}
	for i, step := range neededSteps(h.LoginSteps, h.User) {
		if step.Command == "" {
			return fmt.Errorf("login step %d: empty command", i+1)
		}
		if step.Expect == "" {
			continue
		}
		if step.PasswordKeyring == "" || step.Response != "" || step.PasswordEnv != "" {
			return fmt.Errorf("login step %d (%q): --root takes passwords only from password_keyring", i+1, step.Command)
		}
		if _, err := secret.Resolve(step, h); err != nil {
			return fmt.Errorf("login step %d (%q): %w", i+1, step.Command, err)
		}
	}
	return nil
}

// CommandHash identifies a command in the history without storing its text.
func CommandHash(command string) string {
	sum := sha256.Sum256([]byte(command))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// RunRoot runs command as root on an open connection and returns its exit code.
// The output (stdout and stderr together) goes to out. The command has no stdin.
func RunRoot(client *ssh.Client, h config.HostConfig, command string, out io.Writer) (int, error) {
	if strings.TrimSpace(command) == "" {
		return 1, errors.New("empty command")
	}
	if err := CheckRoot(h); err != nil {
		return 1, err
	}
	session, err := client.NewSession()
	if err != nil {
		return 1, err
	}
	defer session.Close()
	stdout, err := session.StdoutPipe()
	if err != nil {
		return 1, err
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return 1, err
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	// A plain terminal type keeps colours and cursor codes out of the prompts.
	if err := session.RequestPty("dumb", 50, 200, modes); err != nil {
		return 1, err
	}
	nonce, err := newNonce()
	if err != nil {
		return 1, err
	}
	stream := newRootStream(out, nonce)
	insp := newExpectInspector(stream)
	insp.watch()
	if err := session.Shell(); err != nil {
		return 1, err
	}
	closed := make(chan struct{})
	go func() {
		_, _ = io.Copy(insp, stdout)
		stream.close()
		close(closed)
	}()

	code, err := driveRoot(stdin, insp, stream, h, command, nonce)
	if err != nil {
		return 1, err
	}
	logout(stdin, closed)
	return code, nil
}

// logout leaves every shell the chain opened and then the login shell. One
// `exit` at a time: sudo discards input that was typed before it ends.
func logout(stdin io.Writer, closed <-chan struct{}) {
	deadline := time.Now().Add(rootLogoutTimeout)
	for time.Now().Before(deadline) {
		if _, err := io.WriteString(stdin, "exit\n"); err != nil {
			return
		}
		select {
		case <-closed:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// loginTimeout is how long the login shell may take. A step with a longer
// timeout_ms means that somebody may have to approve an MFA push first.
func loginTimeout(steps []config.LoginStep) time.Duration {
	longest := rootShellTimeout
	for _, step := range steps {
		longest = max(longest, time.Duration(step.TimeoutMS)*time.Millisecond)
	}
	return longest
}

// driveRoot does the whole conversation with an open shell.
func driveRoot(stdin io.Writer, insp *expectInspector, stream *rootStream, h config.HostConfig, command, nonce string) (int, error) {
	timeout := loginTimeout(h.LoginSteps)
	if err := insp.settle(timeout, escalationSettle); err != nil {
		return 1, fmt.Errorf("the login shell did not show a prompt within %s, the command was not run", timeout)
	}
	status := func(s string) { statusf("[sshmgr] %s\n", s) }
	if err := escalateOnPTY(h.LoginSteps, h, stdin, insp, escalationIdle, true, status); err != nil {
		return 1, fmt.Errorf("escalation failed, the command was not run: %w", err)
	}
	if _, err := io.WriteString(stdin, rootSetupLine(nonce)); err != nil {
		return 1, fmt.Errorf("prepare the root shell: %w", err)
	}
	isRoot, err := stream.waitReady(rootShellTimeout)
	if err != nil {
		return 1, err
	}
	if !isRoot {
		return 1, errors.New("escalation finished, but the shell is not root; the command was not run (wrong password?)")
	}
	for _, line := range rootCommandLines(command, nonce) {
		if _, err := io.WriteString(stdin, line); err != nil {
			return 1, fmt.Errorf("send the command: %w", err)
		}
	}
	return stream.waitExit()
}

func newNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Marker names. In the lines we type the name and the nonce are printf
// arguments, so an echoed line never contains a complete marker.
func marker(name, nonce string) string { return "__SSHMGR_" + name + "_" + nonce }

func printMarker(name, nonce, suffix string) string {
	return `printf '\n__SSHMGR_%s_%s` + suffix + `\n' ` + name + " " + nonce
}

// rootSetupLine turns echo and the shell history off and reports whether the
// shell is root. The subshell is a test: dash and zsh have no such option.
func rootSetupLine(nonce string) string {
	return `unset HISTFILE; (set +o history) 2>/dev/null && set +o history; stty -echo -onlcr 2>/dev/null; if [ "$(id -u)" = 0 ]; then ` +
		printMarker("READY", nonce, "") + `; else ` + printMarker("DENIED", nonce, "") + "; fi\n"
}

// maxTypedLine stays far below the 4096 bytes a terminal accepts per line.
const maxTypedLine = 1000

// rootCommandLines wraps command between the markers. It runs in a subshell, so
// `exit` in the command does not close our shell. The pipe to cat hides the
// terminal, as in a plain `ssh host cmd`: no pagers, colours or cut lines.
func rootCommandLines(command, nonce string) []string {
	var lines []string
	arg := shellQuote(command)
	if !typeable(arg) {
		// Newlines, tabs and long or non-ASCII text would be changed by the
		// line editor of the remote shell. Send them as octal codes.
		lines = append(lines, "__sshmgr=\n")
		var b strings.Builder
		flush := func() {
			if b.Len() > 0 {
				lines = append(lines, `__sshmgr="$__sshmgr"'`+b.String()+"'\n")
				b.Reset()
			}
		}
		for i := 0; i < len(command); i++ {
			fmt.Fprintf(&b, `\%03o`, command[i])
			if b.Len() >= maxTypedLine-100 {
				flush()
			}
		}
		flush()
		arg = `"$(printf "$__sshmgr")"`
	}
	return append(lines, "{ "+printMarker("BEGIN", nonce, "")+"; ( eval "+arg+" ) </dev/null 2>&1; "+
		printMarker("END", nonce, ":%d")+" \"$?\"; } | cat\n")
}

func typeable(s string) bool {
	if len(s) > maxTypedLine-300 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// rootStream reads the terminal output of a --root session. Everything outside
// the BEGIN and END markers is dropped, the rest goes to out as it arrives.
type rootStream struct {
	out                       io.Writer
	ready, denied, begin, end []byte

	mu       sync.Mutex
	buf      []byte
	inBody   bool
	finished bool
	isRoot   bool
	code     int
	err      error
	readyCh  chan struct{}
	endCh    chan struct{}
}

func newRootStream(out io.Writer, nonce string) *rootStream {
	return &rootStream{
		out:     out,
		ready:   []byte(marker("READY", nonce)),
		denied:  []byte(marker("DENIED", nonce)),
		begin:   []byte(marker("BEGIN", nonce)),
		end:     []byte(marker("END", nonce) + ":"),
		readyCh: make(chan struct{}),
		endCh:   make(chan struct{}),
	}
}

func isClosed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (s *rootStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return len(p), nil
	}
	s.buf = append(s.buf, p...)
	if !s.inBody {
		s.readPreamble()
	}
	if s.inBody {
		s.readBody()
	}
	return len(p), nil
}

func (s *rootStream) readPreamble() {
	if !isClosed(s.readyCh) {
		switch {
		case bytes.Contains(s.buf, s.ready):
			s.isRoot = true
			close(s.readyCh)
		case bytes.Contains(s.buf, s.denied):
			close(s.readyCh)
		}
	}
	if i := bytes.Index(s.buf, s.begin); i >= 0 {
		rest := s.buf[i+len(s.begin):]
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return // the rest of the marker line is still on its way
		}
		s.inBody = true
		s.buf = append([]byte(nil), rest[nl+1:]...)
		return
	}
	if keep := len(s.denied); len(s.buf) > keep {
		s.buf = append(s.buf[:0], s.buf[len(s.buf)-keep:]...)
	}
}

func (s *rootStream) readBody() {
	if i := bytes.Index(s.buf, s.end); i >= 0 {
		rest := s.buf[i+len(s.end):]
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return
		}
		code, err := strconv.Atoi(string(bytes.TrimRight(rest[:nl], "\r")))
		if err != nil {
			s.fail(errors.New("unreadable exit code from the remote shell"))
			return
		}
		// The line break before the marker is ours, not the command's.
		body := bytes.TrimSuffix(s.buf[:i], []byte("\n"))
		s.emit(bytes.TrimSuffix(body, []byte("\r")))
		s.code = code
		s.finished = true
		s.buf = nil
		if s.err == nil {
			close(s.endCh)
		}
		return
	}
	hold := s.heldBack()
	s.emit(s.buf[:len(s.buf)-hold])
	s.buf = append(s.buf[:0], s.buf[len(s.buf)-hold:]...)
}

// heldBack returns how many of the last bytes may be the start of the END line.
func (s *rootStream) heldBack() int {
	longest := 0
	for _, prefix := range []string{"\n", "\r\n"} {
		line := append([]byte(prefix), s.end...)
		for n := min(len(line), len(s.buf)); n > longest; n-- {
			if bytes.HasSuffix(s.buf, line[:n]) {
				longest = n
				break
			}
		}
	}
	return longest
}

func (s *rootStream) emit(p []byte) {
	if len(p) == 0 {
		return
	}
	if _, err := s.out.Write(p); err != nil {
		s.fail(fmt.Errorf("write output: %w", err))
	}
}

func (s *rootStream) fail(err error) {
	if s.finished || s.err != nil {
		return
	}
	s.err = err
	s.finished = true
	if !isClosed(s.readyCh) {
		close(s.readyCh)
	}
	close(s.endCh)
}

// close marks the end of the connection. Output already received is not lost.
func (s *rootStream) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return
	}
	if s.inBody {
		s.emit(s.buf)
	}
	s.fail(errors.New("the connection closed before the command finished, its exit code is unknown"))
}

func (s *rootStream) waitReady(timeout time.Duration) (bool, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.readyCh:
	case <-timer.C:
		return false, fmt.Errorf("the shell did not answer after the escalation within %s", timeout)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isRoot, s.err
}

func (s *rootStream) waitExit() (int, error) {
	<-s.endCh
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return 1, s.err
	}
	return s.code, nil
}
