package sshc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/systeampl/sshmgr/internal/config"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func newSigner(t *testing.T, kind string) ssh.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch kind {
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "ecdsa":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// serveSSH is a server with several host keys, like a stock sshd.
func serveSSH(t *testing.T, keys ...ssh.Signer) string {
	t.Helper()
	conf := &ssh.ServerConfig{NoClientAuth: true}
	for _, k := range keys {
		conf.AddHostKey(k)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _, _, _ = ssh.NewServerConn(c, conf) }()
		}
	}()
	return l.Addr().String()
}

func dialKnown(t *testing.T, addr string, known ...ssh.Signer) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	var lines strings.Builder
	for _, k := range known {
		lines.WriteString(knownhosts.Line([]string{knownhosts.Normalize(addr)}, k.PublicKey()) + "\n")
	}
	if err := os.WriteFile(path, []byte(lines.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHMGR_KNOWN_HOSTS", path)
	port := addr[strings.LastIndex(addr, ":")+1:]
	_, login, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(login, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	h := config.HostConfig{Host: "127.0.0.1", User: "u", Key: keyFile, BatchMode: true}
	for _, d := range port {
		h.Port = h.Port*10 + int(d-'0')
	}
	conf, cleanup, err := clientConfigFor(h)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	conf.Auth = nil
	conf.Timeout = 5 * time.Second
	c, err := ssh.Dial("tcp", addr, conf)
	if err == nil {
		c.Close()
	}
	return err
}

func TestKnownHostIsAcceptedByAnyStoredKeyType(t *testing.T) {
	keys := map[string]ssh.Signer{"ed25519": newSigner(t, "ed25519"), "ecdsa": newSigner(t, "ecdsa"), "rsa": newSigner(t, "rsa")}
	addr := serveSSH(t, keys["ed25519"], keys["ecdsa"], keys["rsa"])
	for kind, key := range keys {
		if err := dialKnown(t, addr, key); err != nil {
			t.Errorf("known by %s: %v", kind, err)
		}
	}
}

func TestChangedHostKeyIsStillRefused(t *testing.T) {
	addr := serveSSH(t, newSigner(t, "ed25519"), newSigner(t, "ecdsa"))
	for _, kind := range []string{"ed25519", "ecdsa", "rsa"} {
		err := dialKnown(t, addr, newSigner(t, kind))
		if err == nil || !strings.Contains(err.Error(), "host key mismatch") {
			t.Errorf("stored %s key differs: want a mismatch, got %v", kind, err)
		}
	}
}

func TestUnknownHostUsesTheDefaults(t *testing.T) {
	addr := serveSSH(t, newSigner(t, "ed25519"))
	if err := dialKnown(t, addr); err == nil || !strings.Contains(err.Error(), "unknown host key") {
		t.Fatalf("want unknown host key, got %v", err)
	}
}
