package oidc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	oidc "github.com/daescha/oidc-issuer"
)

func TestPublicKeyFromPEMFile(t *testing.T) {
	t.Run("returns the PKIX public key in the file", func(t *testing.T) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		must(t, err)
		path := filepath.Join(t.TempDir(), "sa.pub")
		must(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
		pub, err := oidc.PublicKeyFromPEMFile(path)
		must(t, err)
		if !k.PublicKey.Equal(pub) {
			t.Errorf("got key %v, want %v", pub, k.PublicKey)
		}
	})

	t.Run("rejects a file without PEM", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "sa.pub")
		must(t, os.WriteFile(path, []byte("x"), 0o600))
		_, err := oidc.PublicKeyFromPEMFile(path)
		errContains(t, err, "not PEM")
	})
}
