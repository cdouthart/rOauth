package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

// DecodedJWT represents the parsed components of a JWT/JWS string.
type DecodedJWT struct {
	Raw         string         `json:"raw"`
	Header      map[string]any `json:"header,omitempty"`
	Payload     map[string]any `json:"payload,omitempty"`
	Signature   string         `json:"signature,omitempty"`
	ValidFormat bool           `json:"valid_format"`
	Error       string         `json:"error,omitempty"`
}

// DecodeJWT decodes a compact JWS without verifying its signature.
func DecodeJWT(token string) *DecodedJWT {
	token = strings.TrimSpace(token)
	res := &DecodedJWT{Raw: token}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		res.Error = fmt.Sprintf("expected 3 JWT segments, got %d", len(parts))
		return res
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		res.Error = "invalid base64url header: " + err.Error()
		return res
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		res.Error = "invalid JSON header: " + err.Error()
		return res
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		res.Error = "invalid base64url payload: " + err.Error()
		return res
	}
	var pay map[string]any
	if err := json.Unmarshal(payBytes, &pay); err != nil {
		res.Error = "invalid JSON payload: " + err.Error()
		return res
	}

	res.Header = hdr
	res.Payload = pay
	res.Signature = parts[2]
	res.ValidFormat = true
	return res
}

// SignJWT creates and signs a compact JWS using the provided KeyPair.
func SignJWT(header, payload map[string]any, key *KeyPair) (string, error) {
	if key == nil {
		return "", errors.New("signing key is required")
	}
	hdr := make(map[string]any, len(header)+3)
	for k, v := range header {
		hdr[k] = v
	}
	if _, ok := hdr["typ"]; !ok {
		hdr["typ"] = "JWT"
	}
	alg, _ := hdr["alg"].(string)
	if alg == "" {
		alg = key.Alg
		hdr["alg"] = alg
	}
	if _, ok := hdr["kid"]; !ok && key.KID != "" && key.Kty != "oct" {
		hdr["kid"] = key.KID
	}

	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	payJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	sig, err := signBytes([]byte(signingInput), alg, key)
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func signBytes(input []byte, alg string, key *KeyPair) ([]byte, error) {
	switch alg {
	case "HS256", "HS384", "HS512":
		secret, err := key.SecretBytes()
		if err != nil {
			return nil, err
		}
		mac := hmac.New(hashForAlg(alg), secret)
		mac.Write(input)
		return mac.Sum(nil), nil

	case "RS256", "RS384", "RS512":
		signer, err := key.Signer()
		if err != nil {
			return nil, err
		}
		rsaKey, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not RSA")
		}
		h := cryptoHashForAlg(alg)
		digest := sumHash(h, input)
		return rsa.SignPKCS1v15(rand.Reader, rsaKey, h, digest)

	case "PS256", "PS384", "PS512":
		signer, err := key.Signer()
		if err != nil {
			return nil, err
		}
		rsaKey, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not RSA")
		}
		h := cryptoHashForAlg(alg)
		digest := sumHash(h, input)
		return rsa.SignPSS(rand.Reader, rsaKey, h, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})

	case "ES256", "ES384", "ES512":
		signer, err := key.Signer()
		if err != nil {
			return nil, err
		}
		ecKey, ok := signer.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not ECDSA")
		}
		h := cryptoHashForAlg(alg)
		digest := sumHash(h, input)
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, digest)
		if err != nil {
			return nil, err
		}
		coordSize := ecCoordSize(ecKey.Curve)
		sig := make([]byte, coordSize*2)
		copy(sig[coordSize-len(r.Bytes()):coordSize], r.Bytes())
		copy(sig[2*coordSize-len(s.Bytes()):2*coordSize], s.Bytes())
		return sig, nil

	case "EdDSA":
		signer, err := key.Signer()
		if err != nil {
			return nil, err
		}
		edKey, ok := signer.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("key is not Ed25519")
		}
		return ed25519.Sign(edKey, input), nil

	default:
		return nil, fmt.Errorf("unsupported JWS alg: %s", alg)
	}
}

// VerifyJWT verifies a compact JWS against either a public key or an HMAC secret.
func VerifyJWT(token string, pubKey crypto.PublicKey, hmacSecret []byte) (bool, string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return false, "", errors.New("invalid JWT format")
	}
	decoded := DecodeJWT(token)
	if !decoded.ValidFormat {
		return false, "", errors.New(decoded.Error)
	}
	alg, _ := decoded.Header["alg"].(string)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false, alg, err
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	switch alg {
	case "HS256", "HS384", "HS512":
		if len(hmacSecret) == 0 {
			return false, alg, errors.New("HMAC secret is required")
		}
		mac := hmac.New(hashForAlg(alg), hmacSecret)
		mac.Write(signingInput)
		expected := mac.Sum(nil)
		return hmac.Equal(sig, expected), alg, nil

	case "RS256", "RS384", "RS512":
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return false, alg, errors.New("public key is not RSA")
		}
		h := cryptoHashForAlg(alg)
		err := rsa.VerifyPKCS1v15(rsaPub, h, sumHash(h, signingInput), sig)
		return err == nil, alg, err

	case "PS256", "PS384", "PS512":
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return false, alg, errors.New("public key is not RSA")
		}
		h := cryptoHashForAlg(alg)
		err := rsa.VerifyPSS(rsaPub, h, sumHash(h, signingInput), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		return err == nil, alg, err

	case "ES256", "ES384", "ES512":
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return false, alg, errors.New("public key is not ECDSA")
		}
		coordSize := ecCoordSize(ecPub.Curve)
		if len(sig) != coordSize*2 {
			return false, alg, errors.New("invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:coordSize])
		s := new(big.Int).SetBytes(sig[coordSize:])
		h := cryptoHashForAlg(alg)
		okSig := ecdsa.Verify(ecPub, sumHash(h, signingInput), r, s)
		return okSig, alg, nil

	case "EdDSA":
		edPub, ok := pubKey.(ed25519.PublicKey)
		if !ok {
			return false, alg, errors.New("public key is not Ed25519")
		}
		return ed25519.Verify(edPub, signingInput, sig), alg, nil

	default:
		return false, alg, fmt.Errorf("unsupported alg: %s", alg)
	}
}

// VerifyJWTWithJWKS verifies a JWT against a JWKS map (matching kid when present).
func VerifyJWTWithJWKS(token string, jwks map[string]any) (bool, string, error) {
	decoded := DecodeJWT(token)
	if !decoded.ValidFormat {
		return false, "", errors.New(decoded.Error)
	}
	kid, _ := decoded.Header["kid"].(string)
	alg, _ := decoded.Header["alg"].(string)

	var keyMaps []map[string]any
	switch k := jwks["keys"].(type) {
	case []any:
		for _, item := range k {
			if m, ok := item.(map[string]any); ok {
				keyMaps = append(keyMaps, m)
			}
		}
	case []map[string]any:
		keyMaps = k
	default:
		return false, alg, errors.New("invalid JWKS: missing keys array")
	}

	var lastErr error
	for _, jwkMap := range keyMaps {
		if kid != "" {
			if jkid, _ := jwkMap["kid"].(string); jkid != "" && jkid != kid {
				continue
			}
		}
		pub, secret, err := ParseJWK(jwkMap)
		if err != nil {
			lastErr = err
			continue
		}
		okSig, _, err := VerifyJWT(token, pub, secret)
		if okSig {
			return true, alg, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr != nil {
		return false, alg, lastErr
	}
	return false, alg, errors.New("no matching key verified signature")
}

func hashForAlg(alg string) func() hash.Hash {
	switch alg {
	case "HS384", "RS384", "PS384", "ES384":
		return sha512.New384
	case "HS512", "RS512", "PS512", "ES512":
		return sha512.New
	default:
		return sha256.New
	}
}

func cryptoHashForAlg(alg string) crypto.Hash {
	switch alg {
	case "RS384", "PS384", "ES384":
		return crypto.SHA384
	case "RS512", "PS512", "ES512":
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

func sumHash(h crypto.Hash, data []byte) []byte {
	hasher := h.New()
	hasher.Write(data)
	return hasher.Sum(nil)
}

func ecCoordSize(curve elliptic.Curve) int {
	switch curve {
	case elliptic.P384():
		return 48
	case elliptic.P521():
		return 66
	default:
		return 32
	}
}
