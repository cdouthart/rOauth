package jose

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"time"
)

// RandomHex returns n random bytes hex-encoded (length 2*n).
func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// RandomBase64URL returns n random bytes base64url-encoded without padding.
func RandomBase64URL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// PKCEChallenge computes the code_challenge from a code_verifier and method (S256 or plain).
func PKCEChallenge(verifier, method string) string {
	if strings.EqualFold(method, "plain") {
		return verifier
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// GenerateDPoPProof creates an RFC 9449 DPoP proof JWT for the given HTTP method, URL, and optional access token.
func GenerateDPoPProof(method, rawURL, accessToken string, key *KeyPair) (string, error) {
	jwk, err := key.ToPublicJWK()
	if err != nil {
		return "", err
	}
	// DPoP header jwk must not contain private fields; ToPublicJWK only emits public fields.
	delete(jwk, "use")
	delete(jwk, "kid")
	delete(jwk, "alg")

	u, err := url.Parse(rawURL)
	if err == nil {
		u.RawQuery = ""
		u.Fragment = ""
		rawURL = u.String()
	}

	header := map[string]any{
		"typ": "dpop+jwt",
		"alg": key.Alg,
		"jwk": jwk,
	}
	payload := map[string]any{
		"jti": RandomBase64URL(16),
		"htm": strings.ToUpper(method),
		"htu": rawURL,
		"iat": time.Now().Unix(),
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		payload["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}

	// Do not include kid in DPoP header when jwk is embedded
	hdrBytes, err := marshalAndSignDPoP(header, payload, key)
	return hdrBytes, err
}

func marshalAndSignDPoP(header, payload map[string]any, key *KeyPair) (string, error) {
	// SignJWT adds kid if missing; explicitly set kid to nil? Better: pass key copy with empty KID.
	kCopy := *key
	kCopy.KID = ""
	return SignJWT(header, payload, &kCopy)
}
