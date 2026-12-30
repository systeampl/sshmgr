package sshc

import (
	"os/exec"
	"testing"
	"time"
)

// The SSH library and CloseChain both close the connection. The second Close
// used to wait 3 seconds for a signal the first one had already taken.
func TestCmdConnCloseTwiceIsFast(t *testing.T) {
	c, err := newCmdConn(exec.Command("sleep", "30"), "h:22")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = c.Close()
	_ = c.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("closing took %s", d)
	}
}
