package jose

import (
	"testing"
)

func TestSignAndVerifyAllAlgorithms(t *testing.T) {
	algs := []string{"HS256", "HS384", "HS512", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"}
	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			kp, err := GenerateKey("test-"+alg, alg)
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", alg, err)
			}
			tok, err := SignJWT(map[string]any{"typ": "JWT"}, map[string]any{"sub": "alice", "alg_test": alg}, kp)
			if err != nil {
				t.Fatalf("SignJWT(%s): %v", alg, err)
			}
			dec := DecodeJWT(tok)
			if !dec.ValidFormat {
				t.Fatalf("DecodeJWT failed: %s", dec.Error)
			}
			if kp.Kty == "oct" {
				sec, _ := kp.SecretBytes()
				ok, _, err := VerifyJWT(tok, nil, sec)
				if !ok || err != nil {
					t.Fatalf("VerifyJWT(%s) failed: ok=%v err=%v", alg, ok, err)
				}
			} else {
				pub, _ := kp.PublicKey()
				ok, _, err := VerifyJWT(tok, pub, nil)
				if !ok || err != nil {
					t.Fatalf("VerifyJWT(%s) failed: ok=%v err=%v", alg, ok, err)
				}
				jwks := ToJWKS([]*KeyPair{kp})
				ok2, _, err2 := VerifyJWTWithJWKS(tok, jwks)
				if !ok2 || err2 != nil {
					t.Fatalf("VerifyJWTWithJWKS(%s) failed: ok=%v err=%v", alg, ok2, err2)
				}
			}
		})
	}
}

func TestPKCEAndDPoP(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := PKCEChallenge(verifier, "S256")
	if challenge != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("unexpected S256 PKCE challenge: %s", challenge)
	}
	if PKCEChallenge(verifier, "plain") != verifier {
		t.Fatalf("plain PKCE mismatch")
	}

	kp, err := GenerateKey("dpop-1", "ES256")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := GenerateDPoPProof("POST", "https://auth.example.com/token?foo=bar", "access-tok-123", kp)
	if err != nil {
		t.Fatal(err)
	}
	dec := DecodeJWT(proof)
	if !dec.ValidFormat {
		t.Fatalf("invalid DPoP proof: %s", dec.Error)
	}
	if dec.Header["typ"] != "dpop+jwt" {
		t.Fatalf("expected typ dpop+jwt, got %v", dec.Header["typ"])
	}
	if dec.Payload["htu"] != "https://auth.example.com/token" {
		t.Fatalf("expected htu without query, got %v", dec.Payload["htu"])
	}
	if dec.Payload["ath"] == "" {
		t.Fatalf("expected ath claim in DPoP proof")
	}
}
