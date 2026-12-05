package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/daescha/oidc-issuer"
)

func served(docs map[string][]byte) func(context.Context, string) ([]byte, error) {
	return func(_ context.Context, url string) ([]byte, error) {
		if b, ok := docs[url]; ok {
			return b, nil
		}
		return nil, fmt.Errorf("GET %s: 404", url)
	}
}

func issuerDocs(t *testing.T, iss string) *oidc.Documents {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	docs, err := oidc.Build(iss, &k.PublicKey)
	must(t, err)
	return docs
}

func TestCheckIssuer(t *testing.T) {
	ctx := t.Context()
	clusterDocs := issuerDocs(t, issuer)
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

	t.Run("returns the cluster JWKS when the issuer publishes the cluster keys", func(t *testing.T) {
		jwks, err := oidc.CheckIssuer(ctx, issuer, cluster, public(clusterDocs))
		must(t, err)
		eq(t, "jwks", string(jwks), string(clusterDocs.JWKS))
	})

	t.Run("skips the public documents without a public fetch", func(t *testing.T) {
		jwks, err := oidc.CheckIssuer(ctx, issuer, cluster, nil)
		must(t, err)
		eq(t, "jwks", string(jwks), string(clusterDocs.JWKS))
	})

	t.Run("fails when the cluster serves another issuer", func(t *testing.T) {
		_, err := oidc.CheckIssuer(ctx, "https://other.example.test", cluster, nil)
		errContains(t, err, issuer)
	})

	t.Run("fails when the issuer publishes other keys", func(t *testing.T) {
		_, err := oidc.CheckIssuer(ctx, issuer, cluster, public(issuerDocs(t, issuer)))
		errContains(t, err, "does not publish")
	})

	t.Run("fails when the issuer is unreachable", func(t *testing.T) {
		_, err := oidc.CheckIssuer(ctx, issuer, cluster, served(nil))
		errContains(t, err, "404")
	})
}
