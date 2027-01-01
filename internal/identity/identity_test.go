// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package identity

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestTexts compares the texts with the values in the tests of the SolidVNC core.
func TestTexts(t *testing.T) {
	data := []byte("example certificate")
	if got := Catchphrase(data); got != "spender overuse backed pants unbalance" {
		t.Errorf("catchphrase = %q", got)
	}
	const want = "60:A3:FC:80:CD:8D:08:7B:C8:16:8F:65:70:26:9D:C5:00:86:3B:33:74:24:A0:7A:A7:1B:9A:10:4D:C2:5C:7F"
	if got := Fingerprint(data); got != want {
		t.Errorf("fingerprint = %q", got)
	}
}

// TestLoadOrCreate makes a certificate one time, and then uses it again.
func TestLoadOrCreate(t *testing.T) {
	certificate, key := filepath.Join(t.TempDir(), "c.pem"), filepath.Join(t.TempDir(), "k.pem")
	first, err := LoadOrCreate(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreate(certificate, key)
	if err != nil || !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Errorf("the certificate changed: %v", err)
	}
	// A new key for an old certificate would surprise the users.
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(certificate, key); err == nil {
		t.Error("no error for a missing key")
	}
}
