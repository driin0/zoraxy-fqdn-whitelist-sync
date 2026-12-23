package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

// A port already taken makes the plugin's listener fail at once. serve must
// say so on stderr and answer exit status 1: a plugin that exits 0 on a
// failed bind looks to Zoraxy like an ordinary stop, and syncing ends unseen.
func TestServeReportsAFailedBindAndExitsNonZero(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	var stderr bytes.Buffer
	code := serve(addr, &stderr)

	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	prefix := "FQDN Whitelist Sync: listen on " + addr + " failed: "
	if got := stderr.String(); !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, "\n") || len(got) <= len(prefix)+1 {
		t.Errorf("stderr = %q, want %q followed by the error", got, prefix)
	}
}
