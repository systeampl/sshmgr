package transfer

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
)

func localSFTP(t *testing.T) *sftp.Client {
	t.Helper()
	a, b := net.Pipe()
	server, err := sftp.NewServer(a)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve() }()
	client, err := sftp.NewClientPipe(b, b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return client
}

func write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(name string) string {
	b, _ := os.ReadFile(name)
	return string(b)
}

func TestRecursiveCopyTarget(t *testing.T) {
	t.Setenv("SSHMGR_STATE", filepath.Join(t.TempDir(), "state.yaml"))
	t.Setenv("SSHMGR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	sc := localSFTP(t)
	for name, run := range map[string]func(src, dst string) error{
		"upload":   func(src, dst string) error { return upload(sc, src, dst, true, "h") },
		"download": func(src, dst string) error { return download(sc, src, dst, true, "h") },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			src, dst := filepath.Join(root, "app"), filepath.Join(root, "srv")
			write(t, filepath.Join(src, "a.txt"), "new")
			write(t, filepath.Join(dst, "a.txt"), "theirs")

			if err := run(src, dst); err != nil {
				t.Fatal(err)
			}
			if got := read(filepath.Join(dst, "a.txt")); got != "theirs" {
				t.Errorf("a file of the target directory was overwritten with %q", got)
			}
			if got := read(filepath.Join(dst, "app", "a.txt")); got != "new" {
				t.Errorf("srv/app/a.txt = %q", got)
			}
			if err := run(src, filepath.Join(root, "fresh")); err != nil {
				t.Fatal(err)
			}
			if got := read(filepath.Join(root, "fresh", "a.txt")); got != "new" {
				t.Errorf("fresh/a.txt = %q", got)
			}
			if err := run(src+"/.", dst); err != nil {
				t.Fatal(err)
			}
			if got := read(filepath.Join(dst, "a.txt")); got != "new" {
				t.Errorf("app/. did not copy the content, a.txt = %q", got)
			}
		})
	}
}

func TestRemoteHome(t *testing.T) {
	for in, want := range map[string]string{"~": ".", "~/": ".", "~/a/b": "a/b", "/tmp/~/a": "/tmp/~/a", "a": "a", "~bob/x": "~bob/x"} {
		if got := remoteHome(in); got != want {
			t.Errorf("remoteHome(%q) = %q, want %q", in, got, want)
		}
	}
}
