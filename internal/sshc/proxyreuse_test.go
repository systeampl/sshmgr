package sshc

import (
	"os"
	"strings"
	"testing"
)

func TestReuseProxy(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	t.Setenv("XDG_RUNTIME_DIR", dir)
	for command, calls := range map[string]int{
		"ssh jump -W %h:%p":                       1,
		"knock jump 7000; exec ssh -W %h:%p jump": 1,
		"knock jump && ssh jump -W %h:%p":         1,
		"nc -X 5 %h %p":                           0,
		"/opt/my-ssh jump":                        0,
		"cloudflared access ssh --hostname %h":    0,
	} {
		for _, off := range []string{"", "0", "0s"} {
			if got, err := reuseProxy(command, off); err != nil || got != command {
				t.Errorf("%q with %q must stay as it is: %q %v", command, off, got, err)
			}
		}
		got, err := reuseProxy(command, "10m")
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(got, "ControlPersist=600"); n != calls {
			t.Errorf("%q: %d changed calls, want %d: %q", command, n, calls, got)
		}
	}
	for _, bad := range []string{"10", "soon", "-5m", "5ms"} {
		if _, err := reuseProxy("ssh jump", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", dir+"/"+strings.Repeat("x", 60))
	if _, err := reuseProxy("ssh jump", "10m"); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("long directory: %v", err)
	}
	t.Setenv("XDG_RUNTIME_DIR", dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := reuseProxy("ssh jump", "10m"); err == nil {
		t.Error("a directory open to others was accepted")
	}
}
