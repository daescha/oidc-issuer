package oidc_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/daescha/oidc-issuer"
	"go.yaml.in/yaml/v4"
)

const issuer = "https://oidc.example.test/cluster"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func eq[T comparable](t *testing.T, name string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func errContains(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Errorf("err = %v, want one containing %q", err, sub)
	}
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	return k
}

// referenceKeyID recomputes the Kubernetes key ID independently so the tests catch drift in oidc.KeyID.
func referenceKeyID(t *testing.T, pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(t, err)
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func keys(t *testing.T, jwks []byte) []map[string]any {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	must(t, json.Unmarshal(jwks, &doc))
	return doc.Keys
}

func decode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(v.(string))
	must(t, err)
	return b
}

func TestKeyID(t *testing.T) {
	t.Run("is the unpadded base64url SHA-256 of the DER public key", func(t *testing.T) {
		k := rsaKey(t)
		kid, err := oidc.KeyID(&k.PublicKey)
		must(t, err)
		eq(t, "kid", kid, referenceKeyID(t, &k.PublicKey))
		eq(t, "len(raw)", len(decode(t, kid)), sha256.Size)
	})

	t.Run("differs for different keys", func(t *testing.T) {
		a, _ := oidc.KeyID(&rsaKey(t).PublicKey)
		b, _ := oidc.KeyID(&rsaKey(t).PublicKey)
		if a == b {
			t.Errorf("both keys have kid %s", a)
		}
	})
}

func TestBuildRSA(t *testing.T) {
	t.Run("renders a discovery document pointing at the JWKS", func(t *testing.T) {
		docs, err := oidc.Build(issuer, &rsaKey(t).PublicKey)
		must(t, err)
		var d map[string]any
		must(t, json.Unmarshal(docs.Discovery, &d))
		eq(t, "issuer", d["issuer"], any(issuer))
		eq(t, "jwks_uri", d["jwks_uri"], any(issuer+"/openid/v1/jwks"))
		for field, want := range map[string]string{
			"response_types_supported":              "id_token",
			"subject_types_supported":               "public",
			"id_token_signing_alg_values_supported": "RS256",
		} {
			list, _ := d[field].([]any)
			if !slices.Contains(list, any(want)) {
				t.Errorf("%s = %v, want it to contain %q", field, d[field], want)
			}
		}
	})

	t.Run("renders a JWKS whose kid matches the apiserver key id", func(t *testing.T) {
		key := rsaKey(t)
		docs, err := oidc.Build(issuer, &key.PublicKey)
		must(t, err)
		ks := keys(t, docs.JWKS)
		if len(ks) != 1 {
			t.Fatalf("JWKS has %d keys, want 1", len(ks))
		}
		k := ks[0]
		eq(t, "kty", k["kty"], any("RSA"))
		eq(t, "alg", k["alg"], any("RS256"))
		eq(t, "use", k["use"], any("sig"))
		eq(t, "kid", k["kid"], any(referenceKeyID(t, &key.PublicKey)))
		if n := new(big.Int).SetBytes(decode(t, k["n"])); n.Cmp(key.N) != 0 {
			t.Errorf("n = %v, want %v", n, key.N)
		}
		eq(t, "e", int(new(big.Int).SetBytes(decode(t, k["e"])).Int64()), key.E)
	})
}

func TestBuildEC(t *testing.T) {
	t.Run("renders an EC JWK with fixed-width coordinates", func(t *testing.T) {
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		docs, err := oidc.Build(issuer, &ec.PublicKey)
		must(t, err)
		k := keys(t, docs.JWKS)[0]
		eq(t, "kty", k["kty"], any("EC"))
		eq(t, "crv", k["crv"], any("P-256"))
		eq(t, "alg", k["alg"], any("ES256"))
		eq(t, "len(x)", len(decode(t, k["x"])), 32)
	})

	t.Run("left-pads a coordinate with a leading zero byte to the full width", func(t *testing.T) {
		var ec *ecdsa.PrivateKey
		for ec == nil {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			must(t, err)
			if pt, err := k.PublicKey.Bytes(); err == nil && pt[1] == 0 {
				ec = k
			}
		}
		docs, err := oidc.Build(issuer, &ec.PublicKey)
		must(t, err)
		x := decode(t, keys(t, docs.JWKS)[0]["x"])
		eq(t, "len(x)", len(x), 32)
		if !bytes.HasPrefix(x, []byte{0}) {
			t.Errorf("x[0] = %#x, want 0", x[0])
		}
	})
}

func TestAPIServerPatch(t *testing.T) {
	t.Run("configures the apiserver as the self-hosted issuer with extra audiences", func(t *testing.T) {
		patch, err := oidc.APIServerPatch(issuer, "sts.amazonaws.com")
		must(t, err)
		var p struct {
			APIVersion string            `yaml:"apiVersion"`
			Kind       string            `yaml:"kind"`
			ExtraArgs  map[string]string `yaml:"extraArgs"`
		}
		must(t, yaml.Unmarshal([]byte(patch), &p))
		eq(t, "apiVersion", p.APIVersion, "v1alpha1")
		eq(t, "kind", p.Kind, "KubeAPIServerConfig")
		args := p.ExtraArgs
		eq(t, "service-account-issuer", args["service-account-issuer"], issuer)
		eq(t, "service-account-jwks-uri", args["service-account-jwks-uri"], issuer+"/openid/v1/jwks")
		// The issuer stays the primary audience; the STS audience follows so pods can mint tokens for it.
		eq(t, "api-audiences", args["api-audiences"], issuer+",sts.amazonaws.com")
	})

	t.Run("defaults api-audiences to the issuer when none are given", func(t *testing.T) {
		patch, err := oidc.APIServerPatch(issuer)
		must(t, err)
		if want := "api-audiences: " + issuer + "\n"; !strings.Contains(patch, want) {
			t.Errorf("patch does not contain %q:\n%s", want, patch)
		}
	})

	t.Run("rejects an empty issuer", func(t *testing.T) {
		if _, err := oidc.APIServerPatch(""); err == nil {
			t.Error("APIServerPatch accepted an empty issuer")
		}
	})
}

func TestBuildUnsupportedKey(t *testing.T) {
	t.Run("rejects a key type that is not RSA or EC", func(t *testing.T) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		if _, err = oidc.Build(issuer, pub); err == nil {
			t.Error("Build accepted an ed25519 key")
		}
	})
}
