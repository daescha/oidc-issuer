package oidc_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"github.com/daescha/oidc-issuer"
	"encoding/base64"
	"encoding/json"

	"math/big"

	"go.yaml.in/yaml/v4"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const issuer = "https://oidc.example.test/cluster"

// referenceKeyID recomputes the Kubernetes key-id algorithm independently so the
// specs guard against any drift in the implementation.
func referenceKeyID(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	Expect(err).NotTo(HaveOccurred())
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func keys(jwks []byte) []map[string]any {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	Expect(json.Unmarshal(jwks, &doc)).To(Succeed())
	return doc.Keys
}

var _ = Describe("OIDC issuer documents", func() {
	var rsaKey *rsa.PrivateKey

	BeforeEach(func() {
		var err error
		rsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
		Expect(err).NotTo(HaveOccurred())
	})

	Describe("KeyID", func() {
		It("is the unpadded base64url SHA-256 of the DER public key", func() {
			kid, err := oidc.KeyID(&rsaKey.PublicKey)
			Expect(err).NotTo(HaveOccurred())
			Expect(kid).To(Equal(referenceKeyID(&rsaKey.PublicKey)))
			raw, err := base64.RawURLEncoding.DecodeString(kid)
			Expect(err).NotTo(HaveOccurred())
			Expect(raw).To(HaveLen(32)) // SHA-256
		})

		It("differs for different keys", func() {
			other, err := rsa.GenerateKey(rand.Reader, 2048)
			Expect(err).NotTo(HaveOccurred())
			a, _ := oidc.KeyID(&rsaKey.PublicKey)
			b, _ := oidc.KeyID(&other.PublicKey)
			Expect(a).NotTo(Equal(b))
		})
	})

	Describe("Build (RSA)", func() {
		It("renders a discovery document pointing at the JWKS", func() {
			docs, err := oidc.Build(issuer, &rsaKey.PublicKey)
			Expect(err).NotTo(HaveOccurred())
			var d map[string]any
			Expect(json.Unmarshal(docs.Discovery, &d)).To(Succeed())
			Expect(d["issuer"]).To(Equal(issuer))
			Expect(d["jwks_uri"]).To(Equal(issuer + "/openid/v1/jwks"))
			Expect(d["response_types_supported"]).To(ContainElement("id_token"))
			Expect(d["subject_types_supported"]).To(ContainElement("public"))
			Expect(d["id_token_signing_alg_values_supported"]).To(ContainElement("RS256"))
		})

		It("renders a JWKS whose kid matches the apiserver key id", func() {
			docs, err := oidc.Build(issuer, &rsaKey.PublicKey)
			Expect(err).NotTo(HaveOccurred())
			ks := keys(docs.JWKS)
			Expect(ks).To(HaveLen(1))
			k := ks[0]
			Expect(k["kty"]).To(Equal("RSA"))
			Expect(k["alg"]).To(Equal("RS256"))
			Expect(k["use"]).To(Equal("sig"))
			Expect(k["kid"]).To(Equal(referenceKeyID(&rsaKey.PublicKey)))

			n, err := base64.RawURLEncoding.DecodeString(k["n"].(string))
			Expect(err).NotTo(HaveOccurred())
			Expect(new(big.Int).SetBytes(n)).To(Equal(rsaKey.N))
			e, err := base64.RawURLEncoding.DecodeString(k["e"].(string))
			Expect(err).NotTo(HaveOccurred())
			Expect(int(new(big.Int).SetBytes(e).Int64())).To(Equal(rsaKey.E))
		})
	})

	Describe("Build (EC)", func() {
		It("renders an EC JWK with fixed-width coordinates", func() {
			ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			docs, err := oidc.Build(issuer, &ec.PublicKey)
			Expect(err).NotTo(HaveOccurred())
			k := keys(docs.JWKS)[0]
			Expect(k["kty"]).To(Equal("EC"))
			Expect(k["crv"]).To(Equal("P-256"))
			Expect(k["alg"]).To(Equal("ES256"))
			x, err := base64.RawURLEncoding.DecodeString(k["x"].(string))
			Expect(err).NotTo(HaveOccurred())
			Expect(x).To(HaveLen(32))
		})

		It("left-pads a coordinate with a leading zero byte to the full width", func() {
			var ec *ecdsa.PrivateKey
			for ec == nil {
				k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				Expect(err).NotTo(HaveOccurred())
				if pt, err := k.PublicKey.Bytes(); err == nil && pt[1] == 0 {
					ec = k
				}
			}
			docs, err := oidc.Build(issuer, &ec.PublicKey)
			Expect(err).NotTo(HaveOccurred())
			x, err := base64.RawURLEncoding.DecodeString(keys(docs.JWKS)[0]["x"].(string))
			Expect(err).NotTo(HaveOccurred())
			Expect(x).To(HaveLen(32))
			Expect(x[0]).To(BeZero())
		})
	})

	Describe("APIServerPatch", func() {
		It("configures the apiserver as the self-hosted issuer with extra audiences", func() {
			patch, err := oidc.APIServerPatch(issuer, "sts.amazonaws.com")
			Expect(err).NotTo(HaveOccurred())

			var p struct {
				APIVersion string            `yaml:"apiVersion"`
				Kind       string            `yaml:"kind"`
				ExtraArgs  map[string]string `yaml:"extraArgs"`
			}
			Expect(yaml.Unmarshal([]byte(patch), &p)).To(Succeed())
			Expect(p.APIVersion).To(Equal("v1alpha1"))
			Expect(p.Kind).To(Equal("KubeAPIServerConfig"))
			args := p.ExtraArgs
			Expect(args["service-account-issuer"]).To(Equal(issuer))
			Expect(args["service-account-jwks-uri"]).To(Equal(issuer + "/openid/v1/jwks"))
			// the issuer stays the primary (in-cluster) audience; the federated
			// audience is appended so pods can mint tokens for the cloud STS.
			Expect(args["api-audiences"]).To(Equal(issuer + ",sts.amazonaws.com"))
		})

		It("defaults api-audiences to the issuer when none are given", func() {
			patch, err := oidc.APIServerPatch(issuer)
			Expect(err).NotTo(HaveOccurred())
			Expect(patch).To(ContainSubstring("api-audiences: " + issuer + "\n"))
		})

		It("rejects an empty issuer", func() {
			_, err := oidc.APIServerPatch("")
			Expect(err).To(HaveOccurred())
		})
	})

	Describe("Build (unsupported key)", func() {
		It("rejects a key type that is not RSA or EC", func() {
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			_, err = oidc.Build(issuer, pub)
			Expect(err).To(HaveOccurred())
		})
	})
})
