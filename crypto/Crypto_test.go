package crypto

import (
	"crypto/rsa"
	"math/big"
	"strings"
	"testing"
)

type Example struct {
	A string   `json:"a"`
	B uint64   `json:"b"`
	C *big.Int `json:"c"`
}

func example() Example {
	return Example{A: strings.Repeat("Lorem ipsum ", 50), B: 9876, C: big.NewInt(65335)}
}

// testKey generates a throwaway key, so the tests do not depend on local files.
func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := RsaGeneratePrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestRsaSignature(t *testing.T) {
	signature, err := SignRsaMessage(example(), testKey(t))
	if err != nil {
		t.Fatalf("Error signing message %+v", err)
	}
	if len(*signature) != 256 {
		t.Errorf("signature of %d bytes, want 256", len(*signature))
	}
}

func TestRsaSignatureVerification(t *testing.T) {
	key := testKey(t)
	signature, err := SignRsaMessage(example(), key)
	if err != nil {
		t.Fatal(err)
	}

	if !VerifyRsaMessage(example(), &key.PublicKey, *signature) {
		t.Error("valid signature rejected")
	}
	changed := example()
	changed.B++
	if VerifyRsaMessage(changed, &key.PublicKey, *signature) {
		t.Error("signature accepted for a changed message")
	}
	if VerifyRsaMessage(example(), &testKey(t).PublicKey, *signature) {
		t.Error("signature accepted with another key")
	}
}

func TestOtp(t *testing.T) {
	for range 20 {
		otp, err := GenerateOTP(6)
		if err != nil {
			t.Fatal(err)
		}
		if len(otp) != 6 || strings.Trim(otp, otpChars) != "" {
			t.Errorf("invalid OTP %q", otp)
		}
	}
}
