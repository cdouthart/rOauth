# rOauth

A locally-hosted, open-source OAuth 2.0 & OpenID Connect laboratory written in **100% standard-library Go** (`go1.27+`), designed for local and air-gapped testing with zero external runtime or CDN dependencies.

## Features

- **All OAuth 2.0 & OIDC Flows**:
  - **Authorization Code** (with PKCE `S256`/`plain`, PAR RFC 9126, JAR RFC 9101, RAR RFC 9396, `query`/`fragment`/`form_post`)
  - **Implicit Flow** (`token`, `id_token`, `id_token token`)
  - **Hybrid Flow** (`code id_token`, `code token`, `code id_token token`)
  - **Client Credentials**
  - **Device Authorization Grant** (RFC 8628)
  - **Resource Owner Password Credentials (ROPC)**
  - **CIBA** (Client-Initiated Backchannel Authentication)
  - **Refresh Token**
  - **Token Exchange** (RFC 8693)
  - **JWT Bearer Grant** (RFC 7523)
- **Token & Session Lifecycle**:
  - **UserInfo** (`GET`/`POST`, Bearer or DPoP)
  - **Token Introspection** (RFC 7662)
  - **Token Revocation** (RFC 7009)
  - **RP-Initiated Logout**
- **Client Auth & Security**:
  - `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `client_secret_jwt`, `none`
  - **DPoP** (RFC 9449) proof generation
  - Optional TLS skip-verify per environment for local self-signed certificates
- **Discovery & Utilities**:
  - **OIDC Discovery** (`/.well-known/openid-configuration`) & **OAuth Metadata** (`/.well-known/oauth-authorization-server`)
  - **WebFinger** (RFC 7033)
  - **Dynamic Client Registration** (RFC 7591)
  - **JWT Inspector, Signature Verifier & Builder** (HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, EdDSA)
  - **Local Key Manager** (JWK / JWKS / PEM)
  - **HTTP Wire Inspector & cURL Export**
  - **Built-in Sandbox IdP** (`/sandbox-idp/...`) for immediate offline testing

## Quick Start

```bash
go build -o roauth .
./roauth
```

Then open `http://localhost:8080` in your browser.

### Flags

- `-addr`: Listen address (default `127.0.0.1:8080`)
- `-base-url`: External base URL for callbacks and Sandbox IdP (default `http://localhost:8080`)
- `-data`: Path to JSON persistence file (default `~/.roauth/data.json`; pass `""` for in-memory only)
- `-no-sandbox-idp`: Disable the built-in Sandbox IdP

## Testing

```bash
go test ./...
```
