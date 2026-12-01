package jose

import (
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
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// KeyPair represents a signing/verification key managed locally.
type KeyPair struct {
	KID        string `json:"kid"`
	Alg        string `json:"alg"`
	Kty        string `json:"kty"`
	Use        string `json:"use"`
	PrivatePEM string `json:"private_pem,omitempty"`
	PublicPEM  string `json:"public_pem,omitempty"`
	SecretB64  string `json:"secret_b64,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
}

// GenerateKey creates a new cryptographic key pair for the requested JWS algorithm.
func GenerateKey(kid, alg string) (*KeyPair, error) {
	if alg == "" {
		alg = "ES256"
	}
	if kid == "" {
		kid = "key-" + RandomHex(6)
	}

	kp := &KeyPair{
		KID: kid,
		Alg: alg,
		Use: "sig",
	}

	switch alg {
	case "HS256", "HS384", "HS512":
		size := 32
		if alg == "HS384" {
			size = 48
		} else if alg == "HS512" {
			size = 64
		}
		buf := make([]byte, size)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		kp.Kty = "oct"
		kp.SecretB64 = base64.RawURLEncoding.EncodeToString(buf)
		return kp, nil

	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		kp.Kty = "RSA"
		if err := kp.encodeAsymmetric(priv, &priv.PublicKey); err != nil {
			return nil, err
		}
		return kp, nil

	case "ES256", "ES384", "ES512":
		var curve elliptic.Curve
		switch alg {
		case "ES256":
			curve = elliptic.P256()
		case "ES384":
			curve = elliptic.P384()
		case "ES512":
			curve = elliptic.P521()
		}
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		kp.Kty = "EC"
		if err := kp.encodeAsymmetric(priv, &priv.PublicKey); err != nil {
			return nil, err
		}
		return kp, nil

	case "EdDSA":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		kp.Kty = "OKP"
		if err := kp.encodeAsymmetric(priv, pub); err != nil {
			return nil, err
		}
		return kp, nil

	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", alg)
	}
}

func (kp *KeyPair) encodeAsymmetric(priv any, pub any) error {
	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	kp.PrivatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes}))
	kp.PublicPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))
	return nil
}

// Signer returns the crypto.Signer for asymmetric keys.
func (kp *KeyPair) Signer() (crypto.Signer, error) {
	if kp.PrivatePEM == "" {
		return nil, errors.New("no private key PEM present")
	}
	return ParsePrivatePEM(kp.PrivatePEM)
}

// PublicKey returns the crypto.PublicKey for asymmetric keys.
func (kp *KeyPair) PublicKey() (crypto.PublicKey, error) {
	if kp.PublicPEM != "" {
		return ParsePublicPEM(kp.PublicPEM)
	}
	if kp.PrivatePEM != "" {
		s, err := kp.Signer()
		if err != nil {
			return nil, err
		}
		return s.Public(), nil
	}
	return nil, errors.New("no public key available")
}

// SecretBytes returns the raw HMAC secret for oct keys.
func (kp *KeyPair) SecretBytes() ([]byte, error) {
	if kp.SecretB64 == "" {
		return nil, errors.New("no secret configured")
	}
	return base64.RawURLEncoding.DecodeString(kp.SecretB64)
}

// ToPublicJWK converts an asymmetric KeyPair into a public JWK map.
func (kp *KeyPair) ToPublicJWK() (map[string]any, error) {
	if kp.Kty == "oct" {
		return nil, errors.New("cannot export symmetric oct key as public JWK")
	}
	pub, err := kp.PublicKey()
	if err != nil {
		return nil, err
	}
	jwk, err := PublicKeyToJWK(pub)
	if err != nil {
		return nil, err
	}
	jwk["kid"] = kp.KID
	jwk["use"] = kp.Use
	if kp.Alg != "" {
		jwk["alg"] = kp.Alg
	}
	return jwk, nil
}

// PublicKeyToJWK converts a crypto.PublicKey to a JWK map.
func PublicKeyToJWK(pub crypto.PublicKey) (map[string]any, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		eBytes := big.NewInt(int64(k.E)).Bytes()
		return map[string]any{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(eBytes),
		}, nil
	case *ecdsa.PublicKey:
		var crv string
		var coordSize int
		switch k.Curve {
		case elliptic.P256():
			crv = "P-256"
			coordSize = 32
		case elliptic.P384():
			crv = "P-384"
			coordSize = 48
		case elliptic.P521():
			crv = "P-521"
			coordSize = 66
		default:
			return nil, fmt.Errorf("unsupported EC curve")
		}
		return map[string]any{
			"kty": "EC",
			"crv": crv,
			"x":   base64.RawURLEncoding.EncodeToString(padBytes(k.X.Bytes(), coordSize)),
			"y":   base64.RawURLEncoding.EncodeToString(padBytes(k.Y.Bytes(), coordSize)),
		}, nil
	case ed25519.PublicKey:
		return map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(k),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported public key type %T", pub)
	}
}

// ToJWKS builds a JWKS object from a slice of KeyPairs (skipping symmetric keys).
func ToJWKS(keys []*KeyPair) map[string]any {
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		if jwk, err := k.ToPublicJWK(); err == nil {
			out = append(out, jwk)
		}
	}
	return map[string]any{"keys": out}
}

// ParsePrivatePEM parses PKCS8, PKCS1 RSA, or EC private key PEM.
func ParsePrivatePEM(pemStr string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := key.(crypto.Signer); ok {
			return s, nil
		}
		return nil, errors.New("parsed PKCS8 key is not a crypto.Signer")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unable to parse private key PEM")
}

// ParsePublicPEM parses PKIX or PKCS1 public key PEM, or an X.509 certificate PEM.
func ParsePublicPEM(pemStr string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		return pub, nil
	}
	if pub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pub, nil
	}
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		return cert.PublicKey, nil
	}
	return nil, errors.New("unable to parse public key PEM")
}

// ParseJWK parses a JWK map into a crypto.PublicKey or symmetric secret bytes.
func ParseJWK(jwk map[string]any) (crypto.PublicKey, []byte, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "RSA":
		nStr, _ := jwk["n"].(string)
		eStr, _ := jwk["e"].(string)
		nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
		if err != nil {
			return nil, nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
		if err != nil {
			return nil, nil, err
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e <= 0 {
			return nil, nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: e,
		}, nil, nil

	case "EC":
		crv, _ := jwk["crv"].(string)
		xStr, _ := jwk["x"].(string)
		yStr, _ := jwk["y"].(string)
		var curve elliptic.Curve
		switch crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, nil, fmt.Errorf("unsupported EC curve: %s", crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
		if err != nil {
			return nil, nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(yStr)
		if err != nil {
			return nil, nil, err
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}, nil, nil

	case "OKP":
		crv, _ := jwk["crv"].(string)
		if crv != "Ed25519" {
			return nil, nil, fmt.Errorf("unsupported OKP curve: %s", crv)
		}
		xStr, _ := jwk["x"].(string)
		xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
		if err != nil {
			return nil, nil, err
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, nil, errors.New("invalid Ed25519 public key length")
		}
		return ed25519.PublicKey(xBytes), nil, nil

	case "oct":
		kStr, _ := jwk["k"].(string)
		kBytes, err := base64.RawURLEncoding.DecodeString(kStr)
		if err != nil {
			return nil, nil, err
		}
		return nil, kBytes, nil

	default:
		return nil, nil, fmt.Errorf("unsupported JWK kty: %s", kty)
	}
}

// Thumbprint computes the RFC 7638 SHA-256 JWK thumbprint.
func Thumbprint(jwk map[string]any) (string, error) {
	kty, _ := jwk["kty"].(string)
	var canonical map[string]any
	switch kty {
	case "RSA":
		canonical = map[string]any{"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
	case "EC":
		canonical = map[string]any{"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
	case "OKP":
		canonical = map[string]any{"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
	default:
		return "", fmt.Errorf("unsupported kty for thumbprint: %s", kty)
	}
	b, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func padBytes(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}
