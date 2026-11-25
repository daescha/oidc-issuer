package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"github.com/daescha/oidc-issuer"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func served(docs map[string][]byte) func(context.Context, string) ([]byte, error) {
	return func(_ context.Context, url string) ([]byte, error) {
		if b, ok := docs[url]; ok {
			return b, nil
		}
		return nil, fmt.Errorf("GET %s: 404", url)
	}
}

func issuerDocs(iss string) *oidc.Documents {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	docs, err := oidc.Build(iss, &k.PublicKey)
	Expect(err).NotTo(HaveOccurred())
	return docs
}

var _ = Describe("CheckIssuer", func() {
	ctx := context.Background()
	clusterDocs := issuerDocs(issuer)
	cluster := served(map[string][]byte{
		"/" + oidc.DiscoveryPath: clusterDocs.Discovery,
		"/" + oidc.JWKSPath:      clusterDocs.JWKS,
	})
	public := func(docs *oidc.Documents) func(context.Context, string) ([]byte, error) {
		return served(map[string][]byte{
			issuer + "/" + oidc.DiscoveryPath: docs.Discovery,
			issuer + "/" + oidc.JWKSPath:      docs.JWKS,
		})
	}

	It("returns the cluster JWKS when the issuer publishes the cluster keys", func() {
		jwks, err := oidc.CheckIssuer(ctx, issuer, cluster, public(clusterDocs))
		Expect(err).NotTo(HaveOccurred())
		Expect(jwks).To(Equal(clusterDocs.JWKS))
	})

	It("skips the public documents without a public fetch", func() {
		Expect(oidc.CheckIssuer(ctx, issuer, cluster, nil)).To(Equal(clusterDocs.JWKS))
	})

	It("fails when the cluster serves another issuer", func() {
		_, err := oidc.CheckIssuer(ctx, "https://other.example.test", cluster, nil)
		Expect(err).To(MatchError(ContainSubstring(issuer)))
	})

	It("fails when the issuer publishes other keys", func() {
		_, err := oidc.CheckIssuer(ctx, issuer, cluster, public(issuerDocs(issuer)))
		Expect(err).To(MatchError(ContainSubstring("does not publish")))
	})

	It("fails when the issuer is unreachable", func() {
		_, err := oidc.CheckIssuer(ctx, issuer, cluster, served(nil))
		Expect(err).To(MatchError(ContainSubstring("404")))
	})
})
