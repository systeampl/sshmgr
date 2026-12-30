package sshc

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/systeampl/sshmgr/internal/config"
	"github.com/systeampl/sshmgr/internal/secret"
)

// escalate.go implements the in-session, on-demand privilege-escalation hotkey.
// The user presses an ssh-style escape (`~` at line start) followed by `r` to run
// the host's login_steps chain against the live shell — landing as root in the same
// session — instead of auto-firing it at connect (which races with MFA prompts).

// escapeScanner recognises an OpenSSH-style escape sequence in the raw stdin byte
// stream: the escape byte is only special as the first byte of a line, `<esc>r`
// triggers escalation, `<esc><esc>` emits a single literal escape byte, and any
// other `<esc>X` passes both bytes through. It is a pure state machine so the
// trigger logic can be unit-tested without a terminal.
type escapeScanner struct {
	escape      byte
	atLineStart bool
	pending     bool // saw the escape byte at line start, awaiting the action byte
}

func newEscapeScanner(escape byte) *escapeScanner {
	return &escapeScanner{escape: escape, atLineStart: true}
}

// feed processes one input byte and returns the bytes to forward to the remote
// plus whether the escalation action (`<escape>r`) was triggered. Forwarded bytes
// are empty when a byte is held (pending escape) or suppressed (the `<esc>r` pair).
func (s *escapeScanner) feed(b byte) (forward []byte, escalate bool) {
	if s.pending {
		s.pending = false
		switch b {
		case 'r':
			// Consumed `<esc>r`; after escalation the remote prints a fresh prompt.
			s.atLineStart = true
			return nil, true
		case s.escape:
			s.atLineStart = false
			return []byte{s.escape}, false
		default:
			s.atLineStart = isLineEnd(b)
			return []byte{s.escape, b}, false
		}
	}
	if s.atLineStart && b == s.escape {
		s.pending = true
		return nil, false
	}
	s.atLineStart = isLineEnd(b)
	return []byte{b}, false
}

func isLineEnd(b byte) bool { return b == '\n' || b == '\r' }

// expectInspector wraps the session's stdout pump: it always forwards bytes to
// the user's terminal (and log), and — while armed — scans the forwarded stream
// for an expected substring so the escalation runner can wait for a prompt
// without taking the stream away from the live session.
type expectInspector struct {
	out io.Writer

	mu           sync.Mutex
	armed        bool
	watching     bool // collect tail without a pattern, see watch
	pattern      []byte
	acc          []byte
	tail         []byte
	found        chan struct{}
	sawOutput    bool
	lastActivity time.Time
}

func newExpectInspector(out io.Writer) *expectInspector {
	return &expectInspector{out: out}
}

func (e *expectInspector) Write(p []byte) (int, error) {
	n, err := e.out.Write(p)
	e.mu.Lock()
	if (e.armed || e.watching) && n > 0 {
		e.sawOutput = true
		e.lastActivity = time.Now()
		e.tail = append(e.tail, p[:n]...)
		if len(e.tail) > 4096 {
			e.tail = append(e.tail[:0], e.tail[len(e.tail)-4096:]...)
		}
	}
	if e.armed && n > 0 {
		e.acc = append(e.acc, p[:n]...)
		if bytes.Contains(e.acc, e.pattern) {
			e.armed = false
			close(e.found)
		} else {
			// Only the final len(pattern)-1 bytes can participate in a match
			// spanning the next Write. Bound memory even if a noisy command never
			// emits the configured prompt.
			keep := len(e.pattern) - 1
			if keep <= 0 {
				e.acc = e.acc[:0]
			} else if len(e.acc) > keep {
				e.acc = append(e.acc[:0], e.acc[len(e.acc)-keep:]...)
			}
		}
	}
	e.mu.Unlock()
	return n, err
}

// arm starts watching the forwarded byte stream for pattern. Call it before
// writing the command so a prompt that arrives immediately is not missed.
func (e *expectInspector) arm(pattern string) {
	e.mu.Lock()
	e.armed = true
	e.pattern = []byte(pattern)
	e.acc = e.acc[:0]
	e.tail = e.tail[:0]
	e.found = make(chan struct{})
	e.sawOutput = false
	e.lastActivity = time.Now()
	e.mu.Unlock()
}

func (e *expectInspector) disarm() {
	e.mu.Lock()
	e.armed = false
	e.mu.Unlock()
}

// wait blocks until the armed pattern appears (returns true), the output goes
// idle after the command produced a conventional shell prompt without the
// pattern (returns false — cached sudo/passwordless already completed), or
// the hard timeout elapses with no output at all (returns an error). The idle
// path is what stops a re-escalation from hanging when `sudo` has cached creds
// and never reprints its password prompt.
func (e *expectInspector) wait(timeout, idle time.Duration) (bool, error) {
	e.mu.Lock()
	ch := e.found
	pat := string(e.pattern)
	e.mu.Unlock()

	hard := time.NewTimer(timeout)
	defer hard.Stop()
	var idleC <-chan time.Time
	var tick *time.Ticker
	if idle > 0 {
		tick = time.NewTicker(idle / 2)
		idleC = tick.C
		defer tick.Stop()
	}

	for {
		select {
		case <-ch:
			return true, nil
		case <-hard.C:
			e.disarm()
			return false, fmt.Errorf("timeout waiting for %q after %s", pat, timeout)
		case <-idleC:
			e.mu.Lock()
			stillArmed := e.armed
			idleNow := e.sawOutput && time.Since(e.lastActivity) >= idle
			atPrompt := looksLikeShellPrompt(e.tail)
			e.mu.Unlock()
			if stillArmed && idleNow && atPrompt {
				e.disarm()
				return false, nil
			}
		}
	}
}

// watch starts collecting output without looking for a pattern. Call it before
// writing a password, then settle to wait for the shell that password opens.
func (e *expectInspector) watch() {
	e.mu.Lock()
	e.armed = false
	e.watching = true
	e.tail = e.tail[:0]
	e.lastActivity = time.Now()
	e.mu.Unlock()
}

// settle blocks until the output shows that the new shell is ready. su and sudo
// discard input typed before that, and a command sent too early could also land
// in an MFA question. A conventional prompt is enough after a short silence; any
// other last line has to look like a custom prompt and stay quiet for custom.
// Returns an error when neither happens within timeout: the caller must not send
// the next command then.
func (e *expectInspector) settle(timeout, custom time.Duration) error {
	const quiet = 100 * time.Millisecond
	defer func() {
		e.mu.Lock()
		e.watching = false
		e.mu.Unlock()
	}()
	deadline := time.Now().Add(timeout)
	for {
		e.mu.Lock()
		silence := time.Since(e.lastActivity)
		tail := ansiSequence.ReplaceAll(e.tail, nil)
		e.mu.Unlock()
		if silence >= quiet && looksLikeShellPrompt(tail) {
			return nil
		}
		if silence >= custom && mayBeCustomPrompt(tail) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no shell prompt recognised within %s, run the remaining steps by hand", timeout)
		}
		time.Sleep(quiet / 5)
	}
}

// ansiSequence matches colour and mode codes (CSI) and window titles (OSC).
var ansiSequence = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")

// asksSomething matches words of password, MFA and confirmation prompts.
var asksSomething = regexp.MustCompile(`(?i)pass|code|\bpin\b|token|otp|duo|verif|confirm|continue|enter|option|select|choose|press|log ?in|user ?name|y(es)?/n`)

// shellShaped matches a line that starts with user@host or a path, after an
// optional "(venv)" and "[", and the zsh default "host%".
var shellShaped = regexp.MustCompile(`^(\([\w.-]+\) ?)?(\[?([\w.-]+@[\w.-]+|~|/)|[\w.-]+%$)`)

// mayBeCustomPrompt accepts a last line only when it is shaped like a prompt
// (see shellShaped) or has no letters at all (an arrow).
// Everything else may be an MFA or password question in any language, so it is
// refused and the chain stops.
func mayBeCustomPrompt(tail []byte) bool {
	line := tail
	if i := bytes.LastIndexAny(line, "\r\n"); i >= 0 {
		line = line[i+1:]
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 || asksSomething.Match(line) {
		return false
	}
	last := line[len(line)-1]
	if bytes.ContainsRune([]byte(".,:;?!)]"), rune(last)) || isASCIIWord(last) {
		return false
	}
	return shellShaped.Match(line) || !bytes.ContainsFunc(line, unicode.IsLetter)
}

func isASCIIWord(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// looksLikeShellPrompt is deliberately conservative. Silence after arbitrary
// banner text is not proof that sudo succeeded; only a final conventional
// shell prompt lets the optional-prompt path continue. Custom prompts simply
// hit the configured hard timeout, which is safer than injecting the next
// command into an unresolved password/MFA prompt.
func looksLikeShellPrompt(tail []byte) bool {
	line := tail
	if i := bytes.LastIndexAny(line, "\r\n"); i >= 0 {
		line = line[i+1:]
	}
	line = bytes.TrimRight(line, " \t")
	if len(line) == 0 {
		return false
	}
	last := line[len(line)-1]
	return last == '#' || last == '$'
}

// escalationIdle is how long the runner waits for a step's password prompt to
// stop producing output before concluding the command finished without asking
// for a password (e.g. sudo with cached credentials). Generous enough that a
// real, fast su/sudo prompt always wins the race first.
const escalationIdle = 2 * time.Second

// escalationSettle is how long a prompt that does not end in $ or # has to stay
// quiet before it counts as the new shell.
const escalationSettle = 3 * time.Second

// escalateStdinPump copies src (the local terminal) to dst (the remote stdin),
// intercepting the `<escape>r` hotkey at line start. On trigger it runs the
// host's login_steps against the live session via insp, synchronously — which
// holds local keystrokes until the chain finishes or aborts — then resumes
// passthrough. A trigger with no chain configured is a no-op with a status note.
func escalateStdinPump(dst io.Writer, src io.Reader, escape byte, steps []config.LoginStep, h config.HostConfig, insp *expectInspector, status func(string)) {
	sc := newEscapeScanner(escape)
	buf := make([]byte, 4096)
	for {
		n, rerr := src.Read(buf)
		for i := 0; i < n; i++ {
			fwd, esc := sc.feed(buf[i])
			if len(fwd) > 0 {
				if _, werr := dst.Write(fwd); werr != nil {
					return
				}
			}
			if !esc {
				continue
			}
			if len(steps) == 0 {
				if status != nil {
					status("no escalation chain configured for this host")
				}
				continue
			}
			if err := escalateOnPTY(steps, h, dst, insp, escalationIdle, false, status); err != nil && status != nil {
				status("escalation aborted: " + err.Error())
			}
		}
		if rerr != nil {
			return
		}
	}
}

// neededSteps drops the steps that switch to the user we already logged in as:
// `su - admin` does nothing useful for a host with `user: admin`.
func neededSteps(steps []config.LoginStep, user string) []config.LoginStep {
	out := make([]config.LoginStep, 0, len(steps))
	for _, step := range steps {
		if len(out) == 0 && user != "" && suTarget(step.Command) == user {
			continue
		}
		out = append(out, step)
	}
	return out
}

// suTarget returns the user of a plain `su [-|-l|--login] user`, or "".
func suTarget(command string) string {
	f := strings.Fields(command)
	switch {
	case len(f) == 2 && f[0] == "su" && !strings.HasPrefix(f[1], "-"):
		return f[1]
	case len(f) == 3 && f[0] == "su" && (f[1] == "-" || f[1] == "-l" || f[1] == "--login") && !strings.HasPrefix(f[2], "-"):
		return f[2]
	}
	return ""
}

// escalateOnPTY runs the host's login_steps on an open shell. It is the only way
// to escalate: the `~r` hotkey, login_steps at connect and --root all use it.
// waitLast also waits for the prompt after the last step, for callers that go on
// typing; the interactive modes hand the terminal to the user instead.
func escalateOnPTY(steps []config.LoginStep, h config.HostConfig, w io.Writer, insp *expectInspector, idle time.Duration, waitLast bool, status func(string)) error {
	needed := neededSteps(steps, h.User)
	if status != nil && len(needed) < len(steps) {
		status("already " + h.User + ", skipping: " + steps[0].Command)
	}
	return runEscalation(needed, h, w, insp, idle, waitLast, status)
}

// runEscalation drives steps against an already-open, already-pumping session:
// for each step it arms the inspector, writes the command, then waits for the
// expect substring. If the prompt appears it sends the resolved password; if the
// command instead finishes without prompting (output goes idle for `idle` — e.g.
// `sudo` with cached credentials on a re-escalation), it skips the password and
// moves on. On a hard timeout (no output at all) or a resolution error it returns
// WITHOUT sending that step's password, leaving the user at the live shell.
// status, if non-nil, receives human-readable progress lines.
func runEscalation(steps []config.LoginStep, h config.HostConfig, w io.Writer, insp *expectInspector, idle time.Duration, waitLast bool, status func(string)) error {
	for i, step := range steps {
		if step.Command == "" {
			return fmt.Errorf("step %d: empty command", i+1)
		}
		var password string
		if step.Expect != "" {
			var err error
			password, err = secret.Resolve(step, h)
			if err != nil {
				return fmt.Errorf("step %d (%q): resolve response before sending command: %w", i+1, step.Command, err)
			}
		}
		if status != nil {
			status("escalating: " + step.Command)
		}
		waitPrompt := i < len(steps)-1 || waitLast
		if step.Expect != "" {
			insp.arm(step.Expect)
		} else if waitLast {
			insp.watch()
		}
		if _, err := fmt.Fprintf(w, "%s\n", step.Command); err != nil {
			return fmt.Errorf("step %d (%q): write command: %w", i+1, step.Command, err)
		}
		timeout := 30 * time.Second
		if step.TimeoutMS > 0 {
			timeout = time.Duration(step.TimeoutMS) * time.Millisecond
		}
		if step.Expect == "" {
			if waitLast {
				if err := insp.settle(timeout, escalationSettle); err != nil {
					return fmt.Errorf("step %d (%q): %w", i+1, step.Command, err)
				}
			}
			continue
		}
		matched, err := insp.wait(timeout, idle)
		if err != nil {
			return fmt.Errorf("step %d (%q): %w", i+1, step.Command, err)
		}
		if !matched {
			// No password prompt appeared (cached sudo / passwordless): the
			// command already succeeded, so skip the password and continue.
			if status != nil {
				status("no password prompt for " + step.Command + " — continuing")
			}
			continue
		}
		if waitPrompt {
			insp.watch()
		}
		if _, err := fmt.Fprintf(w, "%s\n", password); err != nil {
			return fmt.Errorf("step %d (%q): write password: %w", i+1, step.Command, err)
		}
		if waitPrompt {
			if err := insp.settle(timeout, escalationSettle); err != nil {
				return fmt.Errorf("step %d (%q): %w", i+1, step.Command, err)
			}
		}
	}
	return nil
}
