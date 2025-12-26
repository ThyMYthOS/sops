package pkcs11

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"os"
	"testing"

	"github.com/miekg/pkcs11"
)

// Mocks

type mockSessionFactory struct {
	s p11Session
}

func (f mockSessionFactory) Open(uri string) (p11Session, func(), error) {
	return f.s, func() {}, nil
}

type mockSession struct {
	gotPIN       string
	lastTemplate []*pkcs11.Attribute
}

func (m *mockSession) Login(pin string) error { m.gotPIN = pin; return nil }
func (m *mockSession) Logout() error          { return nil }
func (m *mockSession) Close() error           { return nil }
func (m *mockSession) FindObject(t []*pkcs11.Attribute) (any, error) {
	m.lastTemplate = t
	return &mockObject{}, nil
}
func (m *mockSession) TokenInfo() pkcs11.TokenInfo { return pkcs11.TokenInfo{} }
func (m *mockSession) SlotInfo() pkcs11.SlotInfo   { return pkcs11.SlotInfo{} }

type mockObject struct{}

type mockKeyWrapper struct {
	plaintext []byte
}

func (w mockKeyWrapper) PrivateKey(obj any) rsaDecryptor {
	return mockDecryptor{out: w.plaintext}
}

type mockDecryptor struct {
	out []byte
}

func (d mockDecryptor) Decrypt(mech pkcs11.Mechanism, ciphertext []byte) ([]byte, error) {
	return d.out, nil
}

// Helper to check if a template contains a label attribute with a specific value.
func tmplHasLabel(tmpl []*pkcs11.Attribute, want string) bool {
	for _, a := range tmpl {
		if a.Type == pkcs11.CKA_LABEL && string(a.Value) == want {
			return true
		}
	}
	return false
}

// createTestPublicKey creates a base64-encoded RSA public key for testing.
func createTestPublicKey() (string, error) {
	// Generate a test RSA key pair
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}

	// Encode public key as PKCS#1 DER and then base64
	der := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	return base64.StdEncoding.EncodeToString(der), nil
}

func TestNewMasterKeyFromURI(t *testing.T) {
	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=test-key;" + VendorPubKeyAttr + "=" + pubKeyStr

	key, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if key.URI != uriWithKey {
		t.Fatalf("Expected URI %q, got %q", uriWithKey, key.URI)
	}

	// Verify the public key was parsed correctly
	loadedKey, err := key.loadPublicKey()
	if err != nil {
		t.Fatalf("Failed to load public key: %v", err)
	}
	if loadedKey == nil {
		t.Fatalf("Expected non-nil public key")
	}

	if key.EncryptedKey != "" {
		t.Fatalf("Expected empty EncryptedKey, got %q", key.EncryptedKey)
	}

	if key.CreationDate.IsZero() {
		t.Fatalf("Expected non-zero CreationDate")
	}
}

func TestEncryptIfNeeded(t *testing.T) {
	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=test-key;" + VendorPubKeyAttr + "=" + pubKeyStr
	key, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Failed to create master key: %v", err)
	}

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
	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=my-key;" + VendorPubKeyAttr + "=" + pubKeyStr

	key, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Failed to create master key: %v", err)
	}

	str := key.ToString()
	if str != uriWithKey {
		t.Fatalf("Expected %q, got %q", uriWithKey, str)
	}
}

func TestToMap(t *testing.T) {
	encryptedKey := "encrypted"
	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=my-key;" + VendorPubKeyAttr + "=" + pubKeyStr

	key, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Failed to create master key: %v", err)
	}
	key.SetEncryptedDataKey([]byte(encryptedKey))

	m := key.ToMap()

	if m["uri"] != uriWithKey {
		t.Fatalf("Expected uri %q, got %q", uriWithKey, m["uri"])
	}

	if m["enc"] != encryptedKey {
		t.Fatalf("Expected enc %q, got %q", encryptedKey, m["enc"])
	}

	if _, ok := m["key"]; ok {
		t.Fatalf("Expected key to not be present in map")
	}
	if _, ok := m["created_at"]; !ok {
		t.Fatalf("Expected created_at to be present in map")
	}
}

func TestTypeToIdentifier(t *testing.T) {
	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=test-key;" + VendorPubKeyAttr + "=" + pubKeyStr
	key, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Failed to create master key: %v", err)
	}

	id := key.TypeToIdentifier()
	if id != KeyTypeIdentifier {
		t.Fatalf("Expected %q, got %q", KeyTypeIdentifier, id)
	}
}

func TestEncryptedDataKey(t *testing.T) {
	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=test-key;" + VendorPubKeyAttr + "=" + pubKeyStr
	masterKey, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Failed to create master key: %v", err)
	}
	encryptedKey := []byte("encrypted-data")

	masterKey.SetEncryptedDataKey(encryptedKey)

	result := masterKey.EncryptedDataKey()
	if !bytes.Equal(result, encryptedKey) {
		t.Fatalf("Expected %v, got %v", encryptedKey, result)
	}
}

func TestDecryptWithMockSession(t *testing.T) {
	// Arrange
	defer os.Unsetenv(PKCS11PinEnv)
	os.Setenv(PKCS11PinEnv, "1234")

	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=mykey;" + VendorPubKeyAttr + "=" + pubKeyStr
	key, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Failed to create master key: %v", err)
	}
	key.EncryptedKey = base64.StdEncoding.EncodeToString([]byte("ignored-ciphertext"))

	mockSess := &mockSession{}
	key.sessionFactory = mockSessionFactory{s: mockSess}
	key.keyWrapper = mockKeyWrapper{plaintext: []byte("PLAINTEXT")}

	// Act
	pt, err := key.Decrypt()
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}

	// Assert
	if string(pt) != "PLAINTEXT" {
		t.Fatalf("Decrypt() returned %q, want %q", string(pt), "PLAINTEXT")
	}
	if mockSess.gotPIN != "1234" {
		t.Fatalf("session.Login pin = %q, want %q", mockSess.gotPIN, "1234")
	}
	// Verify that the search template contains expected attributes, incl. label from URI.
	if !tmplHasLabel(mockSess.lastTemplate, "mykey") {
		t.Fatalf("search template does not contain CKA_LABEL=mykey")
	}
	foundClass := false
	foundDecrypt := false
	for _, a := range mockSess.lastTemplate {
		if a.Type == pkcs11.CKA_CLASS {
			foundClass = true
			_ = foundClass
		}
		if a.Type == pkcs11.CKA_DECRYPT {
			foundDecrypt = true
		}
	}
	if !foundDecrypt {
		t.Fatalf("search template missing CKA_DECRYPT")
	}
}

func TestLoadPublicKey(t *testing.T) {
	pubKeyStr, err := createTestPublicKey()
	if err != nil {
		t.Fatalf("Failed to create test public key: %v", err)
	}

	uriWithKey := "pkcs11:object=test-key;" + VendorPubKeyAttr + "=" + pubKeyStr
	key, err := NewMasterKeyFromURI(uriWithKey)
	if err != nil {
		t.Fatalf("Failed to create master key: %v", err)
	}

	// Test with valid RSA public key

	// Test loading
	_, err = key.loadPublicKey()
	if err != nil {
		t.Fatalf("Failed to load valid public key: %v", err)
	}
}
