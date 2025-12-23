package pkcs11

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestNewMasterKeyFromURI(t *testing.T) {
	uri := "pkcs11:object=test-key"
	key := NewMasterKeyFromURI(uri)

	if key.URI != uri {
		t.Fatalf("Expected URI %q, got %q", uri, key.URI)
	}

	if key.EncryptedKey != "" {
		t.Fatalf("Expected empty EncryptedKey, got %q", key.EncryptedKey)
	}

	if key.CreationDate.IsZero() {
		t.Fatalf("Expected non-zero CreationDate")
	}
}

func TestMasterKeysFromURIs(t *testing.T) {
	uris := "pkcs11:object=key1,pkcs11:object=key2,pkcs11:object=key3"
	keys := MasterKeysFromURIs(uris)

	if len(keys) != 3 {
		t.Fatalf("Expected 3 keys, got %d", len(keys))
	}

	expected := []string{"pkcs11:object=key1", "pkcs11:object=key2", "pkcs11:object=key3"}
	for i, key := range keys {
		if key.URI != expected[i] {
			t.Fatalf("Expected URI %q, got %q", expected[i], key.URI)
		}
	}
}

func TestMasterKeysFromURIsEmpty(t *testing.T) {
	keys := MasterKeysFromURIs("")

	if len(keys) != 0 {
		t.Fatalf("Expected 0 keys, got %d", len(keys))
	}
}

func TestEncryptWithCert(t *testing.T) {
	key := NewMasterKeyFromURI("pkcs11:object=test-key")

	// Generate a minimal self-signed RSA certificate and set on key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	key.Cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	plaintext := []byte("test data key")
	if err := key.EncryptIfNeeded(plaintext); err != nil {
		t.Fatalf("EncryptIfNeeded failed: %v", err)
	}
	if key.EncryptedKey == "" {
		t.Fatalf("expected non-empty EncryptedKey after encryption")
	}
}

func TestEncryptIfNeeded(t *testing.T) {
	key := NewMasterKeyFromURI("pkcs11:object=test-key")

	// Provide cert for encryption
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	key.Cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	plaintext := []byte("test data key")

	// First call should encrypt
	if err := key.EncryptIfNeeded(plaintext); err != nil {
		t.Fatalf("EncryptIfNeeded failed: %v", err)
	}
	encrypted := key.EncryptedKey

	// Second call should not encrypt again (EncryptedKey is already set)
	if err := key.EncryptIfNeeded(plaintext); err != nil {
		t.Fatalf("EncryptIfNeeded failed on second call: %v", err)
	}
	if key.EncryptedKey != encrypted {
		t.Fatalf("EncryptedKey changed on second EncryptIfNeeded call")
	}
}

func TestToString(t *testing.T) {
	uri := "pkcs11:object=my-key"
	key := NewMasterKeyFromURI(uri)

	str := key.ToString()
	if str != uri {
		t.Fatalf("Expected %q, got %q", uri, str)
	}
}

func TestToMap(t *testing.T) {
	uri := "pkcs11:object=my-key"
	encryptedKey := "encrypted"
	key := NewMasterKeyFromURI(uri)
	key.SetEncryptedDataKey([]byte(encryptedKey))
	key.Cert = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n"

	m := key.ToMap()

	if m["uri"] != uri {
		t.Fatalf("Expected uri %q, got %q", uri, m["uri"])
	}

	if m["enc"] != encryptedKey {
		t.Fatalf("Expected enc %q, got %q", encryptedKey, m["enc"])
	}

	if _, ok := m["cert"]; !ok {
		t.Fatalf("Expected cert to be present in map")
	}
	if _, ok := m["created_at"]; !ok {
		t.Fatalf("Expected created_at to be present in map")
	}
}

func TestTypeToIdentifier(t *testing.T) {
	key := NewMasterKeyFromURI("pkcs11:object=test")

	id := key.TypeToIdentifier()
	if id != KeyTypeIdentifier {
		t.Fatalf("Expected %q, got %q", KeyTypeIdentifier, id)
	}
}

func TestNeedsRotation(t *testing.T) {
	key := NewMasterKeyFromURI("pkcs11:object=test")

	if key.NeedsRotation() {
		t.Fatalf("Expected NeedsRotation to return false")
	}
}

func TestEncryptedDataKey(t *testing.T) {
	key := NewMasterKeyFromURI("pkcs11:object=test")
	encryptedKey := []byte("encrypted-data")

	key.SetEncryptedDataKey(encryptedKey)

	result := key.EncryptedDataKey()
	if !bytes.Equal(result, encryptedKey) {
		t.Fatalf("Expected %v, got %v", encryptedKey, result)
	}
}
