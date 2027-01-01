// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestOptions examines the options that depend on each other.
func TestOptions(t *testing.T) {
	o, err := parseOptions([]string{"-data", "d", "-turn", "a", "-turn", "b:1", "-turn-secret-file", "s"})
	if err != nil || o.key != filepath.Join("d", "key.pem") || len(o.turn[0]) != 2 {
		t.Errorf("parseOptions() = %+v, %v", o, err)
	}
	for _, line := range []string{"more", "-key k", "-certificate c", "-turn a", "-turn-secret-file s"} {
		if _, err := parseOptions(strings.Fields(line)); err == nil {
			t.Errorf("no error for %q", line)
		}
	}
}

// TestRun starts the gateway and stops it.
func TestRun(t *testing.T) {
	directory := t.TempDir()
	secret := filepath.Join(directory, "secret")
	if err := os.WriteFile(secret, []byte("secret\r\nmore"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readSecret(secret); err != nil || got != "secret" {
		t.Errorf("readSecret() = %q, %v", got, err)
	}
	o, err := parseOptions([]string{"-listen", "127.0.0.1:0", "-data", directory, "-turn", ":3478",
		"-turn-tls", "a", "-turn-secret-file", secret})
	if err != nil {
		t.Fatal(err)
	}
	words, err := serverList(o, 5990)
	if err != nil || len(words()) != 3 || words()[0] != "STUN,-,5990" || !strings.HasPrefix(words()[1], "TURN,-,3478,") ||
		!strings.HasPrefix(words()[2], "TURNTLS,a,5349,") {
		t.Errorf("the servers are %v, %v", words(), err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := run(ctx, o, slog.New(slog.DiscardHandler)); err != nil {
		t.Error(err)
	}
}
