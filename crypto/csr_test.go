package crypto

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestGenerateCSRForEveryKeyAlgorithm(t *testing.T) {
	algorithms := []KeyAlgorithm{
		KeyAlgorithmEC256,
		KeyAlgorithmEC384,
		KeyAlgorithmEC521,
		KeyAlgorithmRSA2048,
		KeyAlgorithmRSA3072,
		KeyAlgorithmRSA4096,
	}

	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			csrPEM, keyPEM, err := GenerateCSR([]string{"example.com"}, alg)
			if err != nil {
				t.Fatal(err)
			}

			block, _ := pem.Decode([]byte(csrPEM))
			if block == nil {
				t.Fatal("no PEM block in the CSR")
			}
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				t.Fatalf("parse CSR: %v", err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatalf("CSR signature: %v", err)
			}
			if got := KeyAlgorithmOf(csr.PublicKey); got != alg {
				t.Errorf("KeyAlgorithmOf = %q, want %q", got, alg)
			}

			key, err := ParsePrivateKeyPEM([]byte(keyPEM))
			if err != nil {
				t.Fatalf("parse private key: %v", err)
			}
			pub, canCompare := key.Public().(interface{ Equal(crypto.PublicKey) bool })
			if !canCompare || !pub.Equal(csr.PublicKey) {
				t.Error("private key does not match the CSR")
			}
		})
	}
}

func TestGeneratePrivateKeyRejectsUnknownAlgorithms(t *testing.T) {
	for _, alg := range []KeyAlgorithm{"", "RSA", "RSA1024", "RSA8192", "EC224", "ED25519", "MLDSA65"} {
		t.Run(string(alg), func(t *testing.T) {
			if _, err := GeneratePrivateKey(alg); err == nil {
				t.Errorf("GeneratePrivateKey(%q) succeeded, want an error", alg)
			}
		})
	}
}

func TestKeyAlgorithmOfUnsupportedKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if got := KeyAlgorithmOf(&key.PublicKey); got != "" {
		t.Errorf("KeyAlgorithmOf(1024-bit key) = %q, want \"\"", got)
	}
}
