package crypto_test

import (
	"path/filepath"
	"testing"

	utils "github.com/bitsbuster/utils/v3/crypto"
)

func TestGenerateCryptoRSA(t *testing.T) {
	dir := t.TempDir()
	privateFile, publicFile := filepath.Join(dir, "key"), filepath.Join(dir, "key.pub")
	if _, err := utils.RsaGenerateAndStore(2048, privateFile, publicFile); err != nil {
		t.Fatal(err)
	}

	privatePem, err := utils.LoadPemFile(privateFile)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := utils.RsaParsePrivateKeyFromPEM(privatePem)
	if err != nil {
		t.Fatal(err)
	}
	publicPem, err := utils.LoadPemFile(publicFile)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := utils.RsaParsePublicKeyFromPEM(publicPem)
	if err != nil {
		t.Fatal(err)
	}

	message := "surprise surprise surprise surprise surprise surprise"
	encrypted, err := utils.RsaEncryptWithPublicKey([]byte(message), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(utils.RsaDecryptWithPrivateKey(encrypted, privateKey)); got != message {
		t.Errorf("decrypted %q, want %q", got, message)
	}
}
