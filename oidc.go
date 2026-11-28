// Package oidc builds the OIDC discovery and JWKS documents for a self-hosted
// issuer backed by a public bucket. The kube-apiserver of a confidential Talos
// cluster signs projected service-account tokens with its service-account key;
// hosting the matching discovery + JWKS at a public URL lets a cloud STS
// validate those tokens and federate the workload to cloud IAM (IRSA-equivalent).
//
// The documents mirror what the apiserver itself serves at /.well-known/
// openid-configuration and /openid/v1/jwks, including the exact key ID
// derivation Kubernetes uses, so the published kid matches the token header.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"

	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Relative object keys served by a Kubernetes OIDC issuer; the discovery
// document lives at DiscoveryPath and points jwks_uri at JWKSPath.
const (
	DiscoveryPath = ".well-known/openid-configuration"
	JWKSPath      = "openid/v1/jwks"
)

// Documents are the rendered issuer artifacts to publish to the bucket.
type Documents struct {
	Discovery []byte // JSON for DiscoveryPath
	JWKS      []byte // JSON for JWKSPath
}

// Build renders the discovery and JWKS documents for the given issuer URL and
// service-account public key. issuer must be the https URL the apiserver is
// configured with (--service-account-issuer) and under which these documents
// are reachable.
func Build(issuer string, pub crypto.PublicKey) (*Documents, error) {
	key, err := jwk(pub)
	if err != nil {
		return nil, err
	}
	discovery, err := json.Marshal(map[string]any{
		"issuer":                                issuer,
		"jwks_uri":                              issuer + "/" + JWKSPath,
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{key.Alg},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal discovery: %w", err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []jsonWebKey{key}})
	if err != nil {
		return nil, fmt.Errorf("marshal jwks: %w", err)
	}
	return &Documents{Discovery: discovery, JWKS: jwks}, nil
}

// APIServerPatch renders the Talos control-plane config patch that turns the
// cluster into a self-hosted OIDC issuer: the kube-apiserver signs projected
// service-account tokens with issuer as their `iss`, advertises the JWKS at the
// public URL, and (with extraAudiences) permits pods to mint tokens for the
// federated cloud STS. The issuer stays the primary audience so in-cluster token
// validation is unchanged; extraAudiences are appended.
func APIServerPatch(issuer string, extraAudiences ...string) (string, error) {
	if issuer == "" {
		return "", errors.New("issuer is empty")
	}
	audiences := append([]string{issuer}, extraAudiences...)
	b, err := yaml.Marshal(map[string]any{
		"apiVersion": "v1alpha1",
		"kind":       "KubeAPIServerConfig",
		"extraArgs": map[string]string{
			"service-account-issuer":   issuer,
			"service-account-jwks-uri": issuer + "/" + JWKSPath,
			"api-audiences":            strings.Join(audiences, ","),
		},
	})
	if err != nil {
		return "", fmt.Errorf("marshal apiserver patch: %w", err)
	}
	return string(b), nil
}

// KeyID derives the JWK key ID exactly as Kubernetes does: the base64url
// (unpadded) SHA-256 of the DER-encoded (PKIX) public key. The published JWKS
// kid must equal this or token validation at the STS fails.
func KeyID(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

type jsonWebKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	// RSA
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`
	// EC
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

func jwk(pub crypto.PublicKey) (jsonWebKey, error) {
	kid, err := KeyID(pub)
	if err != nil {
		return jsonWebKey{}, err
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return jsonWebKey{
			Kty: "RSA", Kid: kid, Alg: "RS256", Use: "sig",
			N: b64(k.N.Bytes()),
			E: b64(big.NewInt(int64(k.E)).Bytes()),
		}, nil
	case *ecdsa.PublicKey:
		alg, err := ecAlg(k)
		if err != nil {
			return jsonWebKey{}, err
		}
		raw, err := k.Bytes()
		if err != nil {
			return jsonWebKey{}, fmt.Errorf("encode ec key: %w", err)
		}
		size := (len(raw) - 1) / 2
		return jsonWebKey{
			Kty: "EC", Kid: kid, Alg: alg, Use: "sig",
			Crv: k.Curve.Params().Name,
			X:   b64(raw[1 : 1+size]),
			Y:   b64(raw[1+size:]),
		}, nil
	default:
		return jsonWebKey{}, fmt.Errorf("unsupported service-account key type %T", pub)
	}
}

func ecAlg(k *ecdsa.PublicKey) (string, error) {
	switch k.Curve.Params().BitSize {
	case 256:
		return "ES256", nil
	case 384:
		return "ES384", nil
	case 521:
		return "ES512", nil
	default:
		return "", fmt.Errorf("unsupported EC curve %q", k.Curve.Params().Name)
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Fetch returns the document at a URL, or at a path for a cluster's API server.
type Fetch func(ctx context.Context, url string) ([]byte, error)

// CheckIssuer returns the cluster JWKS once the cluster serves issuer and public publishes the cluster keys.
func CheckIssuer(ctx context.Context, issuer string, cluster, public Fetch) ([]byte, error) {
	served, err := discover(ctx, cluster, "/"+DiscoveryPath)
	if err != nil {
		return nil, fmt.Errorf("reading the cluster's OIDC discovery: %w", err)
	}
	if served.Issuer != issuer {
		return nil, fmt.Errorf("the cluster serves service account issuer %q, and the configured issuer is %q", served.Issuer, issuer)
	}
	jwks, err := cluster(ctx, "/"+JWKSPath)
	if err != nil {
		return nil, fmt.Errorf("reading the cluster's JWKS: %w", err)
	}
	if public == nil {
		return jwks, nil
	}
	doc, err := discover(ctx, public, issuer+"/"+DiscoveryPath)
	if err != nil {
		return nil, fmt.Errorf("reading the OIDC discovery of %s: %w", issuer, err)
	}
	published, err := public(ctx, doc.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("reading the JWKS of %s: %w", issuer, err)
	}
	want, err := parseKeys(jwks)
	if err != nil {
		return nil, err
	}
	have, err := parseKeys(published)
	if err != nil {
		return nil, err
	}
	for _, k := range want {
		k.Kid, k.Alg, k.Use = "", "", ""
		if !slices.ContainsFunc(have, func(h jsonWebKey) bool { h.Kid, h.Alg, h.Use = "", "", ""; return h == k }) {
			return nil, fmt.Errorf("%s does not publish the cluster's service account signing keys at %s", issuer, doc.JWKSURI)
		}
	}
	return jwks, nil
}

// HTTPGet fetches a public URL.
func HTTPGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	return body, nil
}

func discover(ctx context.Context, fetch Fetch, url string) (doc struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}, err error) {
	b, err := fetch(ctx, url)
	if err != nil {
		return doc, err
	}
	if err = json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("parsing %s: %w", url, err)
	}
	return doc, nil
}

func parseKeys(jwks []byte) ([]jsonWebKey, error) {
	var doc struct {
		Keys []jsonWebKey `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &doc); err != nil {
		return nil, fmt.Errorf("parsing JWKS: %w", err)
	}
	return doc.Keys, nil
}
