package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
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

// Zoraxy's UI proxy forwards /term from the panel's visitors too: only a
// request without the header that proxy sets reaches the SDK's handler.
func TestTerminateRefusesTheUIProxy(t *testing.T) {
	stopped := 0
	h := guardTerminate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { stopped++ }))
	for _, header := range []string{"token", ""} {
		req := httptest.NewRequest("GET", UI_PATH+"/term", nil)
		req.Header.Set("X-Zoraxy-Csrf", header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || stopped != 0 {
			t.Fatalf("through the UI proxy (%q): status %d, stopped %d times", header, w.Code, stopped)
		}
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", UI_PATH+"/term", nil))
	if stopped != 1 {
		t.Error("Zoraxy's own request did not stop the plugin")
	}
}
