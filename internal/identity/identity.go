// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial

// Package identity has the certificate of the gateway, and the texts with
// which a person examines it.
package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"strings"
	"time"
)

// These values are the same as in the SolidVNC core. Its docs/encryption.md
// gives the method.
const (
	purpose   = "SolidVNC catchphrase 1"
	wordCount = 5
	rounds    = 4096
)

//go:embed words.txt
var wordFile string

// Fingerprint gives the SHA-256 value of a certificate as "AB:CD:...".
//   - certificate: the DER data.
func Fingerprint(certificate []byte) string {
	sum := sha256.Sum256(certificate)
	return strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
}

// Catchphrase gives the words that SolidVNC shows for a certificate.
//   - certificate: the DER data.
func Catchphrase(certificate []byte) string {
	var words []string
	for line := range strings.Lines(wordFile) {
		if !strings.HasPrefix(line, "#") {
			words = append(words, strings.TrimSpace(line))
		}
	}
	sum := sha256.Sum256(certificate)
	hash := sha256.Sum256(append([]byte(purpose), sum[:]...))
	for range rounds - 1 {
		hash = sha256.Sum256(hash[:])
	}
	phrase := make([]string, wordCount)
	for i := range phrase {
		phrase[i] = words[binary.BigEndian.Uint32(hash[i*4:])%uint32(len(words))]
	}
	return strings.Join(phrase, " ")
}

// LoadOrCreate reads the certificate and its key. If the two files do not
// exist, it makes them, and the key signs the certificate itself.
//   - certificateFile: the PEM file of the certificate.
//   - keyFile: the PEM file of the private key.
func LoadOrCreate(certificateFile, keyFile string) (tls.Certificate, error) {
	_, certificateError := os.Stat(certificateFile)
	_, keyError := os.Stat(keyFile)
	if errors.Is(certificateError, fs.ErrNotExist) && errors.Is(keyError, fs.ErrNotExist) {
		if err := create(certificateFile, keyFile); err != nil {
			return tls.Certificate{}, fmt.Errorf("make a certificate: %w", err)
		}
	}
	return tls.LoadX509KeyPair(certificateFile, keyFile)
}

// create makes a key and a certificate.
//   - certificateFile, keyFile: the new files.
func create(certificateFile, keyFile string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	// SolidVNC remembers the certificate, thus it must not end.
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "SolidVNC gateway"},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyData, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writePEM(keyFile, "PRIVATE KEY", keyData, 0o600); err != nil {
		return err
	}
	return writePEM(certificateFile, "CERTIFICATE", certificate, 0o644)
}

// writePEM writes a new PEM file. It does not replace a file.
//   - name: the file.
//   - kind: the type in the PEM text.
//   - data: the DER data.
//   - mode: the permissions.
func writePEM(name, kind string, data []byte, mode fs.FileMode) error {
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	return errors.Join(pem.Encode(file, &pem.Block{Type: kind, Bytes: data}), file.Close())
}
