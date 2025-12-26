/*
Package pkcs11 contains an implementation of the github.com/getsops/sops/v3.MasterKey
interface that encrypts and decrypts the data key using PKCS#11 hardware tokens.

Design:
  - Encryption: RSA public-key wrapping (PKCS#1 v1.5) with the public key from a X.509
    certificate stored in the metadata. This works without accessing the PKCS#11 device.
  - Decryption: Requires PKCS#11 device + PIN. Uses the token's private key to decrypt
    the wrapped data key. We locate the private key by matching the certificate's CKA_ID.
*/
package pkcs11

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miekg/pkcs11"
	"github.com/miekg/pkcs11/p11"
	"github.com/sirupsen/logrus"

	"github.com/getsops/sops/v3/logging"
)

const (
	// KeyTypeIdentifier is the string used to identify a PKCS#11 MasterKey.
	KeyTypeIdentifier = "pkcs11"
	// PKCS11ProviderModuleEnv is the environment variable containing the path to the PKCS#11 library.
	PKCS11ProviderModuleEnv = "PKCS11_PROVIDER_MODULE"
	// PKCS11PinEnv allows supplying the user PIN non-interactively.
	PKCS11PinEnv = "PKCS11_PIN"
	// VendorPubKeyAttr is the PKCS#11 URI attribute name for the embedded public key.
	VendorPubKeyAttr = "vendor-pubkey"
	// pkcs11TTL is the duration after which a MasterKey requires rotation.
	pkcs11TTL = time.Hour * 24 * 30 * 6
)

var (
	log *logrus.Logger
)

func init() {
	log = logging.NewLogger("PKCS11")
}

// Internal, mock-friendly abstractions

// p11Session abstracts the subset of p11.Session we use.
type p11Session interface {
	Login(pin string) error
	Logout() error
	Close() error
	FindObject(template []*pkcs11.Attribute) (any, error)
	TokenInfo() pkcs11.TokenInfo
	SlotInfo() pkcs11.SlotInfo
}

// sessionFactory abstracts session creation and slot selection.
type sessionFactory interface {
	Open(uri string) (p11Session, func(), error)
}

// keyWrapper abstracts creation of a decrypt-capable private key wrapper.
type keyWrapper interface {
	PrivateKey(obj any) rsaDecryptor
}

// rsaDecryptor is the minimal interface needed to decrypt via PKCS#11.
type rsaDecryptor interface {
	Decrypt(mech pkcs11.Mechanism, ciphertext []byte) ([]byte, error)
}

// defaultKeyWrapper uses p11.PrivateKey directly.
type defaultKeyWrapper struct{}

func (d defaultKeyWrapper) PrivateKey(obj any) rsaDecryptor {
	return p11.PrivateKey(obj.(p11.Object))
}

// p11SessionAdapter adapts p11.Session to p11Session.
type p11SessionAdapter struct {
	s         p11.Session
	slotInfo  pkcs11.SlotInfo
	tokenInfo pkcs11.TokenInfo
}

func (a p11SessionAdapter) Login(pin string) error                        { return a.s.Login(pin) }
func (a p11SessionAdapter) Logout() error                                 { return a.s.Logout() }
func (a p11SessionAdapter) Close() error                                  { return a.s.Close() }
func (a p11SessionAdapter) FindObject(t []*pkcs11.Attribute) (any, error) { return a.s.FindObject(t) }
func (a p11SessionAdapter) TokenInfo() pkcs11.TokenInfo                   { return a.tokenInfo }
func (a p11SessionAdapter) SlotInfo() pkcs11.SlotInfo                     { return a.slotInfo }

// defaultSessionFactory implements sessionFactory via p11.OpenModule.
// It relies on p11's internal module-caching and does not call Destroy().
type defaultSessionFactory struct{}

func (f defaultSessionFactory) Open(uriStr string) (p11Session, func(), error) {
	if os.Getenv(PKCS11ProviderModuleEnv) == "" {
		return nil, func() {}, fmt.Errorf("environment variable %s not set", PKCS11ProviderModuleEnv)
	}
	module, err := p11.OpenModule(os.Getenv(PKCS11ProviderModuleEnv))
	if err != nil {
		return nil, func() {}, fmt.Errorf("failed to open PKCS#11 module: %w", err)
	}

	uri, err := parsePKCS11URI(uriStr)
	if err != nil {
		return nil, func() {}, err
	}

	slots, err := module.Slots()
	if err != nil {
		return nil, func() {}, fmt.Errorf("failed to get PKCS#11 slots: %w", err)
	}
	if len(slots) == 0 {
		return nil, func() {}, errors.New("no PKCS#11 slots available")
	}

	for _, slot := range slots {
		tokenInfo, err := slot.TokenInfo()
		if err != nil {
			log.Warnf("failed to get token info for slot: %v", err)
			continue
		}
		if tokenInfo.Flags&pkcs11.CKF_TOKEN_INITIALIZED == 0 {
			continue
		}
		if !uri.matchesSlot(slot.ID(), tokenInfo) {
			continue
		}
		slotInfo, err := slot.Info()
		if err != nil {
			log.Warnf("failed to get slot info for slot %d: %v", slot.ID(), err)
			continue
		}
		sess, err := slot.OpenSession()
		if err != nil {
			log.Warnf("failed to open session on slot %d: %v", slot.ID(), err)
			continue
		}
		cleanup := func() { _ = sess.Close() }
		return p11SessionAdapter{s: sess, slotInfo: slotInfo, tokenInfo: tokenInfo}, cleanup, nil
	}
	return nil, func() {}, fmt.Errorf("no matching slot for PKCS#11 URI %q", uriStr)
}

// Defaults used in production; can be overridden in tests.
var (
	_defaultSessionFactory sessionFactory = defaultSessionFactory{}
	_defaultKeyWrapper     keyWrapper     = defaultKeyWrapper{}
)

// MasterKey is a PKCS#11 key used to securely store SOPS' data key by
// wrapping it with an RSA public key and unwrapping it using a PKCS#11 token.
type MasterKey struct {
	// URI contains the RFC7512 PKCS#11 URI identifying the certificate/private key pair.
	URI string
	// EncryptedKey contains the SOPS data key encrypted with RSA.
	EncryptedKey string
	// CreationDate of the MasterKey, used to determine if rotation is needed.
	CreationDate time.Time

	// publicKey contains the parsed RSA public key used for encryption.
	publicKey crypto.PublicKey

	// test hooks
	sessionFactory sessionFactory
	keyWrapper     keyWrapper
}

// NewMasterKeyFromURI creates a new MasterKey from a PKCS#11 URI with embedded vendor-pubkey attribute.
// The URI must contain a vendor-pubkey attribute with the base64-encoded public key.
// Format: pkcs11:token=mytoken;object=mykey;vendor-pubkey=<base64>
func NewMasterKeyFromURI(uriStr string) (*MasterKey, error) {
	parsed, err := parsePKCS11URI(uriStr)
	if err != nil {
		return nil, fmt.Errorf("invalid PKCS#11 URI: %w", err)
	}

	pubKeyStr := parsed.attr(VendorPubKeyAttr)
	if pubKeyStr == "" {
		return nil, fmt.Errorf("PKCS#11 URI missing required %s attribute: %s", VendorPubKeyAttr, uriStr)
	}

	// Parse the public key
	pubKeyDER, err := base64.StdEncoding.DecodeString(pubKeyStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64 public key: %w", err)
	}

	// Try to parse as PKCS#1 (RSA) first
	var pubKey crypto.PublicKey
	if rsaKey, err := x509.ParsePKCS1PublicKey(pubKeyDER); err == nil {
		pubKey = rsaKey
	} else {
		// Fall back to PKIX format
		if pkixKey, err := x509.ParsePKIXPublicKey(pubKeyDER); err != nil {
			return nil, fmt.Errorf("failed to parse DER public key: %w", err)
		} else {
			pubKey = pkixKey
		}
	}

	return &MasterKey{
		URI:          uriStr, // Keep the full URI including vendor-pubkey
		publicKey:    pubKey,
		CreationDate: time.Now().UTC(),
	}, nil
}

// NewMasterKeysFromURIs creates multiple MasterKeys from a comma-separated list of PKCS#11 URIs.
func NewMasterKeysFromURIs(urisStr string) ([]*MasterKey, error) {
	var keys []*MasterKey
	if strings.TrimSpace(urisStr) == "" {
		return keys, nil
	}

	// Parse comma-separated URIs with embedded vendor-pubkey attribute
	// Format: pkcs11:token=mytoken;object=mykey;vendor-pubkey=<base64>,pkcs11:...
	for uriStr := range strings.SplitSeq(urisStr, ",") {
		uriStr = strings.TrimSpace(uriStr)
		if uriStr == "" {
			continue
		}

		key, err := NewMasterKeyFromURI(uriStr)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}

	return keys, nil
}

// Encrypt encrypts (wraps) the data key with the RSA public key from the certificate.
// This does NOT require the PKCS#11 device to be present as the certificate is already stored.
func (key *MasterKey) Encrypt(dataKey []byte) error {
	pub, err := key.loadPublicKey()
	if err != nil {
		return fmt.Errorf("failed to get public key: %w", err)
	}

	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("unsupported public key type %T: only RSA is supported", pub)
	}

	// Encrypt using RSA PKCS#1 v1.5 for maximum PKCS#11 compatibility.
	// Note: if your token supports RSA-OAEP, this can be enhanced.
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, dataKey)
	if err != nil {
		return fmt.Errorf("failed to RSA-encrypt data key: %w", err)
	}

	key.SetEncryptedDataKey([]byte(base64.StdEncoding.EncodeToString(ciphertext)))
	log.WithField("uri", key.URI).Info("Encryption (RSA) succeeded")
	return nil
}

// EncryptIfNeeded encrypts the data key only if it hasn't been encrypted already.
func (key *MasterKey) EncryptIfNeeded(dataKey []byte) error {
	if key.EncryptedKey == "" {
		return key.Encrypt(dataKey)
	}
	return nil
}

// EncryptedDataKey returns the encrypted data key this master key holds.
func (key *MasterKey) EncryptedDataKey() []byte {
	return []byte(key.EncryptedKey)
}

// SetEncryptedDataKey sets the encrypted data key for this master key.
func (key *MasterKey) SetEncryptedDataKey(enc []byte) {
	key.EncryptedKey = string(enc)
}

// Decrypt decrypts the EncryptedKey using the PKCS#11 token with PIN authentication.
// It resolves the PIN from environment variables when available, locates the private key
// corresponding to the PKCS#11 URI, and performs RSA decryption on the wrapped data key.
func (key *MasterKey) Decrypt() ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key.EncryptedKey))
	if err != nil {
		return nil, fmt.Errorf("failed to base64-decode encrypted key: %w", err)
	}

	// Acquire a session via factory (mockable)
	sf := key.sessionFactory
	if sf == nil {
		sf = _defaultSessionFactory
	}
	session, cleanup, err := sf.Open(key.URI)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	// Resolve PIN
	pin, err := resolvePIN(trimPaddedString(string(session.TokenInfo().Label)))
	if err != nil {
		return nil, err
	}
	if err := session.Login(pin); err != nil {
		if pkcs11Err, ok := err.(pkcs11.Error); ok && pkcs11Err == pkcs11.CKR_PIN_INCORRECT {
			return nil, errors.New("Incorrect PIN entered; Please check your PIN and try again")
		}
		return nil, fmt.Errorf("login failed: %w", err)
	}
	defer func() { _ = session.Logout() }()

	uri, err := parsePKCS11URI(key.URI)
	if err != nil {
		return nil, err
	}

	// Build template for private key search
	keyTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
	}
	if label := uri.objectLabel(); label != "" {
		keyTemplate = append(keyTemplate, pkcs11.NewAttribute(pkcs11.CKA_LABEL, label))
	}
	if id := uri.idBytes(); len(id) > 0 {
		keyTemplate = append(keyTemplate, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}

	// Find private key
	obj, err := session.FindObject(keyTemplate)
	if err != nil {
		if errors.Is(err, p11.ErrNoObjectsFound) {
			return nil, fmt.Errorf("private key not found for URI %q", key.URI)
		}
		return nil, fmt.Errorf("failed to find private key: %w", err)
	}

	// Decrypt via wrapper (mockable)
	kw := key.keyWrapper
	if kw == nil {
		kw = _defaultKeyWrapper
	}
	mechanism := pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)
	plaintext, err := kw.PrivateKey(obj).Decrypt(*mechanism, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("PKCS#11 RSA decrypt failed: %w", err)
	}

	log.WithField("uri", key.URI).Info("Decryption (RSA via PKCS#11) succeeded")
	return plaintext, nil
}

// NeedsRotation returns whether the data key needs to be rotated.
func (key *MasterKey) NeedsRotation() bool {
	return time.Since(key.CreationDate) > pkcs11TTL
}

// ToString converts the key to a string representation.
func (key *MasterKey) ToString() string {
	return key.URI
}

// ToMap converts the MasterKey to a map for serialization purposes.
func (key *MasterKey) ToMap() map[string]interface{} {
	out := make(map[string]interface{})
	out["uri"] = key.URI
	out["created_at"] = key.CreationDate.UTC().Format(time.RFC3339)
	out["enc"] = key.EncryptedKey
	return out
}

// TypeToIdentifier returns the string identifier for the MasterKey type.
func (key *MasterKey) TypeToIdentifier() string {
	return KeyTypeIdentifier
}

// loadPublicKey returns the RSA public key decoded from the stored base64 DER.
// If the key is not present, it returns an error.
// During encryption, the token must not be used.
func (key *MasterKey) loadPublicKey() (crypto.PublicKey, error) {
	if key.publicKey == nil {
		return nil, errors.New("no public key present in metadata")
	}
	return key.publicKey, nil
}
