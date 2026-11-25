package oidc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"

	oidc "github.com/daescha/oidc-issuer"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("PublicKeyFromPEMFile", func() {
	It("returns the PKIX public key in the file", func() {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		Expect(err).NotTo(HaveOccurred())
		path := filepath.Join(GinkgoT().TempDir(), "sa.pub")
		Expect(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)).To(Succeed())
		pub, err := oidc.PublicKeyFromPEMFile(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(k.PublicKey.Equal(pub)).To(BeTrue())
	})

	It("rejects a file without PEM", func() {
		path := filepath.Join(GinkgoT().TempDir(), "sa.pub")
		Expect(os.WriteFile(path, []byte("x"), 0o600)).To(Succeed())
		_, err := oidc.PublicKeyFromPEMFile(path)
		Expect(err).To(MatchError(ContainSubstring("not PEM")))
	})
})
