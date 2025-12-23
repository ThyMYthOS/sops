package pkcs11_test

import (
	"context"
	"encoding/pem"
	"os"
	"testing"

	"github.com/getsops/sops/v3/keyservice"
	"github.com/getsops/sops/v3/pkcs11"
)

// TestSoftHSM_EncryptDecrypt exercises the PKCS#11 path via KeyService when SoftHSMv2 is available.
// The test is skipped unless PKCS11_PROVIDER_MODULE is set and at least one token slot is present.
func TestSoftHSM_EncryptDecrypt(t *testing.T) {
	module := os.Getenv(pkcs11.PKCS11ProviderModuleEnv)
	if module == "" {
		t.Skipf("PKCS11_PROVIDER_MODULE not set; skipping SoftHSM integration test")
	}

	// Try to list URIs; skip if none
	uris, err := pkcs11.ListAvailableKeys()
	if err != nil {
		t.Skipf("no PKCS#11 device or no certificates: %v", err)
	}
	if len(uris) == 0 {
		t.Skip("no certificates found on PKCS#11 device; skipping")
	}
	uri := uris[0]

	// Build MasterKey and fetch/store certificate (for offline encrypt)
	mk := pkcs11.NewMasterKeyFromURI(uri)
	_, certDER, err := pkcs11.GetPublicKeyAndCert(uri)
	if err != nil {
		t.Skipf("could not fetch certificate from token: %v", err)
	}
	// Store PEM certificate on the key to enable offline encryption
	mk.Cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	// Route through KeyService
	ks := keyservice.NewLocalClient()
	key := keyservice.KeyFromMasterKey(mk)
	plaintext := []byte("sops-data-key-test")

	encRsp, err := ks.Encrypt(context.TODO(), &keyservice.EncryptRequest{Key: &key, Plaintext: plaintext})
	if err != nil {
		t.Fatalf("KeyService Encrypt failed: %v", err)
	}

	mk.SetEncryptedDataKey(encRsp.Ciphertext)
	pin := os.Getenv("PKCS11_PIN")
	if pin == "" {
		pin = os.Getenv("PKCS11_TEST_PIN")
	}
	if pin != "" {
		t.Setenv("PKCS11_PIN", pin)
		decRsp, err := ks.Decrypt(context.TODO(), &keyservice.DecryptRequest{Key: &key, Ciphertext: encRsp.Ciphertext})
		if err != nil {
			t.Fatalf("KeyService Decrypt failed with provided PIN: %v", err)
		}
		if string(decRsp.Plaintext) != string(plaintext) {
			t.Fatalf("decrypted plaintext mismatch: expected %q, got %q", plaintext, decRsp.Plaintext)
		}
	}
}
