# oidc-issuer

Cloud workload identity for a self-managed Kubernetes cluster, such as Talos, without exposing its apiserver.

Managed Kubernetes gives pods cloud credentials out of the box: EKS has IRSA, GKE and AKS have workload identity.
A self-managed cluster on the same clouds gets the same result from two static JSON files and one apiserver flag.

## How it works

- The apiserver signs projected service account tokens as JWTs with an issuer, a subject and an audience.
- Cloud security token services (STS) accept JWTs from any OpenID Connect issuer whose signing keys they can fetch.
- This package renders the discovery document and the JWKS that the apiserver serves itself.
- You publish both to a public bucket and point the apiserver's issuer at that bucket.
- The private signing key stays in the cluster; the bucket holds only public data.

```mermaid
sequenceDiagram
  participant Pod
  participant API as kube-apiserver
  participant STS as Cloud STS
  participant B as Public bucket
  Pod->>API: request projected token (audience = sts)
  API-->>Pod: JWT signed with SA key, iss = bucket URL
  Pod->>STS: exchange JWT for cloud credentials
  STS->>B: GET /.well-known/openid-configuration
  STS->>B: GET /openid/v1/jwks
  STS-->>Pod: short-lived cloud credentials
```

## Usage

```go
pub, err := oidc.PublicKeyFromPEMFile("sa.pub")
docs, err := oidc.Build("https://bucket.example.com/my-cluster", pub)
// upload docs.Discovery to <issuer>/.well-known/openid-configuration
// upload docs.JWKS to <issuer>/openid/v1/jwks
patch, err := oidc.APIServerPatch("https://bucket.example.com/my-cluster", "sts.amazonaws.com")
// apply patch as a Talos control-plane config patch
```

| Function | Purpose |
|---|---|
| `Build` | Renders the discovery document and JWKS for an issuer URL and an RSA or EC public key |
| `KeyID` | Derives the `kid` as Kubernetes does: unpadded base64url SHA-256 of the PKIX DER key |
| `APIServerPatch` | Renders a Talos `KubeAPIServerConfig` patch setting issuer, JWKS URI and audiences |
| `CheckIssuer` | Verifies the cluster serves the issuer and the public JWKS holds every cluster key |
| `PublicKeyFromPEMFile` | Reads a PKIX public key from a PEM file |

The `kid` must match the token header, or the STS rejects every exchange with "key not found".
The algorithm follows the key: `RS256` for RSA, `ES256`, `ES384` or `ES512` by EC curve.

## Cloud trust setup

| Cloud | Documents | Trust object | Per workload |
|---|---|---|---|
| AWS | Public S3 bucket | IAM OIDC provider for the bucket URL, audience `sts.amazonaws.com` | IAM role with a web-identity trust policy on the service account subject |
| GCP | JWKS uploaded inline to the provider | Workload identity pool and OIDC provider | IAM binding on the pool principal |
| Azure | Public blob container | Federated identity credential on a managed identity | User-assigned managed identity |

## Build and test

```sh
go build ./... && go test ./...
```
