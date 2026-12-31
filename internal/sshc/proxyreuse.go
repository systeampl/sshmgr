package sshc

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// sshWord matches `ssh` where a shell command starts.
var sshWord = regexp.MustCompile(`(^|[;&|(]|\bexec\s)(\s*)ssh(\s)`)

// CanReuseProxy reports whether proxy_reuse can work with this proxy_command.
func CanReuseProxy(command string) bool { return sshWord.MatchString(command) }

// ProxyReuseTime parses proxy_reuse. Empty and "0" mean off.
func ProxyReuseTime(value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 || d > 0 && d < time.Second {
		return 0, fmt.Errorf("invalid proxy_reuse %q (want a time like 10m, or 0 for off)", value)
	}
	return d, nil
}

// reuseProxy adds OpenSSH connection sharing to the ssh calls in command.
func reuseProxy(command, value string) (string, error) {
	keep, err := ProxyReuseTime(value)
	if err != nil || keep == 0 || !CanReuseProxy(command) {
		return command, err
	}
	dir, err := controlDir()
	if err != nil {
		return "", fmt.Errorf("proxy_reuse: %w", err)
	}
	options := fmt.Sprintf("-o ControlMaster=auto -o ControlPersist=%d -o ControlPath=%s",
		int(keep.Seconds()), shellQuote(filepath.Join(dir, "cm-%C")))
	return sshWord.ReplaceAllStringFunc(command, func(match string) string {
		return match + options + " "
	}), nil
}

// maxControlDir leaves room in the 104 bytes of a socket path (macOS, Linux has
// 108) for "/cm-", the 40 characters of %C and the suffix ssh adds for a while.
const maxControlDir = 104 - 1 - 4 - 40 - 18

// controlDir returns a private directory for the control sockets.
func controlDir() (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		// Not os.TempDir: on macOS that path alone is almost too long.
		base = filepath.Join("/tmp", fmt.Sprintf("sshmgr-%d", os.Getuid()))
	}
	dir := filepath.Join(base, "sshmgr")
	if len(dir) > maxControlDir {
		return "", fmt.Errorf("%s is too long for a socket path", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, d := range []string{base, dir} {
		info, err := os.Lstat(d)
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 || !ownedByUs(info) {
			return "", fmt.Errorf("%s must be a directory only you can open", d)
		}
	}
	return dir, nil
}
