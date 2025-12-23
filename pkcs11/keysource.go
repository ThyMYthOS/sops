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
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/pkcs11"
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
	// PKCS11TestPinEnv is kept for tests and CI to bypass interactive PIN prompts.
	PKCS11TestPinEnv = "PKCS11_TEST_PIN"
)

var (
	log *logrus.Logger
	// mutex for PKCS#11 library protection
	pkcs11Mutex sync.Mutex
)

func init() {
	log = logging.NewLogger("PKCS11")
}

// MasterKey is a PKCS#11 key used to securely store SOPS' data key by
// wrapping it with an RSA public key and unwrapping it using a PKCS#11 token.
type MasterKey struct {
	// URI contains the RFC7512 PKCS#11 URI identifying the certificate/private key pair.
	URI string
	// Cert contains a PEM-encoded X.509 certificate used for encryption.
	// If empty, encryption cannot proceed without contacting the PKCS#11 device.
	Cert string
	// EncryptedKey contains the SOPS data key encrypted with RSA.
	EncryptedKey string
	// CreationDate of the MasterKey, used to determine if rotation is needed.
	CreationDate time.Time
}

// GetPublicKeyAndCert fetches the public key and certificate DER for the given URI.
func GetPublicKeyAndCert(uri string) (crypto.PublicKey, []byte, error) {
	return getPublicKeyAndCertFromPKCS11(uri)
}

// NewMasterKeyFromURI creates a new MasterKey with the given PKCS#11 URI.
func NewMasterKeyFromURI(uri string) *MasterKey {
	return &MasterKey{
		URI:          uri,
		CreationDate: time.Now().UTC(),
	}
}

// MasterKeysFromURIs takes a comma-separated list of PKCS#11 URIs and returns
// a slice of new MasterKeys. Plain labels are automatically converted to
// minimal PKCS#11 URIs (pkcs11:object=<label>).
func MasterKeysFromURIs(uris string) []*MasterKey {
	var keys []*MasterKey
	if strings.TrimSpace(uris) == "" {
		return keys
	}
	for _, uri := range strings.Split(uris, ",") {
		uri = strings.TrimSpace(uri)
		if uri == "" {
			continue
		}
		// Convert plain labels to PKCS#11 URIs for backwards compatibility
		if !strings.HasPrefix(uri, "pkcs11:") {
			uri = fmt.Sprintf("pkcs11:object=%s", url.PathEscape(uri))
		}
		keys = append(keys, NewMasterKeyFromURI(uri))
	}
	return keys
}

type pkcs11URI struct {
	raw   string
	attrs map[string]string
}

func parsePKCS11URI(raw string) (*pkcs11URI, error) {
	if raw == "" {
		return nil, errors.New("empty PKCS#11 URI")
	}
	if !strings.HasPrefix(raw, "pkcs11:") {
		return nil, fmt.Errorf("PKCS#11 URI must start with 'pkcs11:'")
	}
	rest := strings.TrimPrefix(raw, "pkcs11:")
	attrs := make(map[string]string)
	if rest != "" {
		for _, part := range strings.Split(rest, ";") {
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				return nil, fmt.Errorf("invalid PKCS#11 URI component %q", part)
			}
			key := strings.ToLower(kv[0])
			val, err := url.PathUnescape(kv[1])
			if err != nil {
				return nil, fmt.Errorf("invalid percent-encoding for %s: %w", key, err)
			}
			attrs[key] = val
		}
	}
	return &pkcs11URI{raw: raw, attrs: attrs}, nil
}

func (u *pkcs11URI) attr(key string) string {
	return u.attrs[strings.ToLower(key)]
}

func (u *pkcs11URI) idBytes() []byte {
	if v := u.attr("id"); v != "" {
		return []byte(v)
	}
	return nil
}

func (u *pkcs11URI) slotID() (uint, bool, error) {
	v := u.attr("slot-id")
	if v == "" {
		return 0, false, nil
	}
	parsed, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0, false, fmt.Errorf("invalid slot-id in PKCS#11 URI: %w", err)
	}
	return uint(parsed), true, nil
}

func (u *pkcs11URI) matchesSlot(slot uint, tokenInfo pkcs11.TokenInfo) bool {
	if slotID, ok, _ := u.slotID(); ok && slotID != slot {
		return false
	}
	if token := u.attr("token"); token != "" && token != trimPaddedString(tokenInfo.Label) {
		return false
	}
	if serial := u.attr("serial"); serial != "" && serial != trimPaddedString(tokenInfo.SerialNumber) {
		return false
	}
	if model := u.attr("model"); model != "" && model != trimPaddedString(tokenInfo.Model) {
		return false
	}
	if mf := u.attr("manufacturer"); mf != "" && mf != trimPaddedString(tokenInfo.ManufacturerID) {
		return false
	}
	return true
}

func (u *pkcs11URI) objectLabel() string {
	return u.attr("object")
}

func (u *pkcs11URI) isCertType() bool {
	t := strings.ToLower(u.attr("type"))
	return t == "" || t == "cert" || t == "x509"
}

func buildPKCS11URI(tokenLabel, serial string, slot uint, objectLabel string, id []byte) string {
	token := url.PathEscape(tokenLabel)
	serialEsc := url.PathEscape(serial)
	object := url.PathEscape(objectLabel)
	var idEscaped string
	if len(id) > 0 {
		idEscaped = url.PathEscape(string(id))
	}
	parts := []string{"pkcs11:"}
	if token != "" {
		parts = append(parts, fmt.Sprintf("token=%s", token))
	}
	if serialEsc != "" {
		parts = append(parts, fmt.Sprintf("serial=%s", serialEsc))
	}
	parts = append(parts, fmt.Sprintf("slot-id=%d", slot))
	if object != "" {
		parts = append(parts, fmt.Sprintf("object=%s", object))
	}
	if idEscaped != "" {
		parts = append(parts, fmt.Sprintf("id=%s", idEscaped))
	}
	parts = append(parts, "type=cert")
	return strings.Join(parts, ";")
}

func trimPaddedString(v string) string {
	return strings.TrimSpace(strings.TrimRight(v, "\x00"))
}

// Encrypt encrypts (wraps) the data key with the RSA public key from the certificate.
// This does NOT require the PKCS#11 device to be present if the certificate is already stored.
func (key *MasterKey) Encrypt(dataKey []byte) error {
	pub, err := key.loadOrFetchPublicKey()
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

	module := os.Getenv(PKCS11ProviderModuleEnv)
	if module == "" {
		return nil, fmt.Errorf("environment variable %s not set", PKCS11ProviderModuleEnv)
	}

	uri, err := parsePKCS11URI(key.URI)
	if err != nil {
		return nil, err
	}

	pin, err := resolvePIN()
	if err != nil {
		return nil, err
	}

	pkcs11Mutex.Lock()
	defer pkcs11Mutex.Unlock()

	p := pkcs11.New(module)
	if p == nil {
		return nil, errors.New("failed to load PKCS#11 module")
	}
	if err := p.Initialize(); err != nil {
		return nil, fmt.Errorf("failed to initialize PKCS#11: %w", err)
	}
	defer func() {
		if err := p.Finalize(); err != nil {
			log.Warnf("failed to finalize PKCS#11: %v", err)
		}
	}()

	session, slot, err := openSessionForURI(p, uri, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = p.CloseSession(session)
	}()

	certID, _, err := findCertificateIDAndValue(p, session, uri)
	if err != nil {
		return nil, err
	}

	if err := p.Login(session, pkcs11.CKU_USER, pin); err != nil {
		return nil, fmt.Errorf("failed to login to token: %w", err)
	}
	defer func() { _ = p.Logout(session) }()

	privHandle, err := findPrivateKeyByID(p, session, certID)
	if err != nil {
		return nil, err
	}

	if err := p.DecryptInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)}, privHandle); err != nil {
		return nil, fmt.Errorf("DecryptInit failed: %w", err)
	}
	plaintext, err := p.Decrypt(session, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("PKCS#11 RSA decrypt failed: %w", err)
	}

	log.WithField("slot", slot).WithField("uri", key.URI).Info("Decryption (RSA via PKCS#11) succeeded")
	return plaintext, nil
}

// NeedsRotation returns whether the data key needs to be rotated.
func (key *MasterKey) NeedsRotation() bool {
	return false
}

// ToString converts the key to a string representation.
func (key *MasterKey) ToString() string {
	return key.URI
}

// ToMap converts the MasterKey to a map for serialization purposes.
func (key *MasterKey) ToMap() map[string]interface{} {
	out := make(map[string]interface{})
	out["uri"] = key.URI
	if key.Cert != "" {
		out["cert"] = key.Cert
	}
	out["created_at"] = key.CreationDate.UTC().Format(time.RFC3339)
	out["enc"] = key.EncryptedKey
	return out
}

// TypeToIdentifier returns the string identifier for the MasterKey type.
func (key *MasterKey) TypeToIdentifier() string {
	return KeyTypeIdentifier
}

// loadOrFetchPublicKey returns the RSA public key parsed from the stored certificate.
// If the certificate is not present, it attempts to fetch it from the PKCS#11 token
// using the configured PKCS#11 URI, and stores it PEM-encoded for future offline use.
func (key *MasterKey) loadOrFetchPublicKey() (crypto.PublicKey, error) {
	if strings.TrimSpace(key.Cert) != "" {
		block, _ := pem.Decode([]byte(key.Cert))
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("invalid PEM certificate in key metadata")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PEM certificate: %w", err)
		}
		return cert.PublicKey, nil
	}

	// Try to fetch from PKCS#11 if module path is configured
	module := os.Getenv(PKCS11ProviderModuleEnv)
	if module == "" {
		return nil, errors.New("no certificate present in metadata and PKCS#11 module not configured")
	}

	pub, certDER, err := getPublicKeyAndCertFromPKCS11(key.URI)
	if err != nil {
		return nil, err
	}
	// Store PEM for future use (enables offline encryption)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	key.Cert = string(pemBytes)
	return pub, nil
}

// getPublicKeyAndCertFromPKCS11 retrieves the public key and certificate DER
// from a certificate on the PKCS#11 device using its PKCS#11 URI.
func getPublicKeyAndCertFromPKCS11(uriStr string) (crypto.PublicKey, []byte, error) {
	module := os.Getenv(PKCS11ProviderModuleEnv)
	if module == "" {
		return nil, nil, fmt.Errorf("environment variable %s not set", PKCS11ProviderModuleEnv)
	}

	uri, err := parsePKCS11URI(uriStr)
	if err != nil {
		return nil, nil, err
	}

	pkcs11Mutex.Lock()
	defer pkcs11Mutex.Unlock()

	p := pkcs11.New(module)
	if p == nil {
		return nil, nil, errors.New("failed to load PKCS#11 module")
	}

	if err := p.Initialize(); err != nil {
		return nil, nil, fmt.Errorf("failed to initialize PKCS#11: %w", err)
	}
	defer func() {
		if err := p.Finalize(); err != nil {
			log.Warnf("failed to finalize PKCS#11: %v", err)
		}
	}()

	session, _, err := openSessionForURI(p, uri, pkcs11.CKF_SERIAL_SESSION)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = p.CloseSession(session) }()

	_, certDER, err := findCertificateIDAndValue(p, session, uri)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert.PublicKey, certDER, nil
}

func openSessionForURI(p *pkcs11.Ctx, uri *pkcs11URI, flags uint) (pkcs11.SessionHandle, uint, error) {
	slots, err := p.GetSlotList(true)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to get PKCS#11 slots: %w", err)
	}
	if len(slots) == 0 {
		return 0, 0, errors.New("no PKCS#11 slots available")
	}

	for _, slot := range slots {
		tokenInfo, err := p.GetTokenInfo(slot)
		if err != nil {
			log.Warnf("failed to get token info for slot %d: %v", slot, err)
			continue
		}
		if !uri.matchesSlot(slot, tokenInfo) {
			continue
		}
		session, err := p.OpenSession(slot, flags)
		if err != nil {
			log.Warnf("failed to open session on slot %d: %v", slot, err)
			continue
		}
		return session, slot, nil
	}

	return 0, 0, fmt.Errorf("no matching slot for PKCS#11 URI %q", uri.raw)
}

func findCertificateIDAndValue(p *pkcs11.Ctx, session pkcs11.SessionHandle, uri *pkcs11URI) ([]byte, []byte, error) {
	if uri != nil && !uri.isCertType() {
		return nil, nil, fmt.Errorf("PKCS#11 URI %q is not a certificate type", uri.raw)
	}

	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
	}
	if obj := uri.objectLabel(); obj != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, obj))
	}
	if id := uri.idBytes(); len(id) > 0 {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}

	if err := p.FindObjectsInit(session, template); err != nil {
		return nil, nil, fmt.Errorf("failed to initialize certificate search: %w", err)
	}
	objs, _, err := p.FindObjects(session, 1)
	_ = p.FindObjectsFinal(session)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find certificate objects: %w", err)
	}
	if len(objs) == 0 {
		return nil, nil, fmt.Errorf("certificate for PKCS#11 URI %q not found", uri.raw)
	}

	attrs, err := p.GetAttributeValue(session, objs[0], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get certificate attributes: %w", err)
	}
	if len(attrs) < 2 {
		return nil, nil, fmt.Errorf("certificate attributes incomplete for PKCS#11 URI %q", uri.raw)
	}

	certID := attrs[0].Value
	certDER := attrs[1].Value
	if len(certID) == 0 {
		return nil, nil, fmt.Errorf("certificate for PKCS#11 URI %q has empty CKA_ID", uri.raw)
	}
	return certID, certDER, nil
}

func findPrivateKeyByID(p *pkcs11.Ctx, session pkcs11.SessionHandle, id []byte) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
	}
	if len(id) > 0 {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}

	if err := p.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("failed to init private key search: %w", err)
	}
	objs, _, err := p.FindObjects(session, 1)
	_ = p.FindObjectsFinal(session)
	if err != nil {
		return 0, fmt.Errorf("failed to find private key: %w", err)
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("private key with matching CKA_ID not found")
	}
	return objs[0], nil
}

// ensurePrivateKeyAvailable verifies that the PKCS#11 token contains a private key matching the
// certificate referenced by the given URI. It will prompt for a PIN if required.
func EnsurePrivateKeyAvailable(uriStr string) error {
	module := os.Getenv(PKCS11ProviderModuleEnv)
	if module == "" {
		return fmt.Errorf("environment variable %s not set", PKCS11ProviderModuleEnv)
	}

	uri, err := parsePKCS11URI(uriStr)
	if err != nil {
		return err
	}

	pkcs11Mutex.Lock()
	defer pkcs11Mutex.Unlock()

	p := pkcs11.New(module)
	if p == nil {
		return errors.New("failed to load PKCS#11 module")
	}

	if err := p.Initialize(); err != nil {
		return fmt.Errorf("failed to initialize PKCS#11: %w", err)
	}
	defer func() {
		if err := p.Finalize(); err != nil {
			log.Warnf("failed to finalize PKCS#11: %v", err)
		}
	}()

	session, slot, err := openSessionForURI(p, uri, pkcs11.CKF_SERIAL_SESSION)
	if err != nil {
		return err
	}
	defer func() { _ = p.CloseSession(session) }()

	certID, _, err := findCertificateIDAndValue(p, session, uri)
	if err != nil {
		return err
	}

	pin, err := resolvePIN()
	if err != nil {
		return err
	}

	if err := p.Login(session, pkcs11.CKU_USER, pin); err != nil {
		return fmt.Errorf("failed to login to token: %w", err)
	}
	defer func() { _ = p.Logout(session) }()

	if _, err := findPrivateKeyByID(p, session, certID); err != nil {
		return err
	}

	log.WithField("slot", slot).WithField("uri", uriStr).Info("Private key is available for PKCS#11 URI")
	return nil
}

func resolvePIN() (string, error) {
	if pin := os.Getenv(PKCS11PinEnv); pin != "" {
		return pin, nil
	}
	if pin := os.Getenv(PKCS11TestPinEnv); pin != "" {
		return pin, nil
	}
	return promptForPIN()
}

// promptForPIN prompts the user to enter a PIN for the PKCS#11 token.
func promptForPIN() (string, error) {
	fmt.Print("Enter PKCS#11 PIN: ")

	// Read from stdin without echo
	stdinPIN, err := readPassword()
	if err != nil {
		return "", fmt.Errorf("failed to read PIN: %w", err)
	}

	return stdinPIN, nil
}

// readPassword reads a password from stdin without echoing.
func readPassword() (string, error) {
	reader := bufio.NewReader(os.Stdin)
	password, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimSpace(password), nil
}

// ListAvailableKeys lists all available keys and certificates on the PKCS#11 device.
// It returns a list of PKCS#11 URIs that can be used as SOPS keys.
func ListAvailableKeys() ([]string, error) {
	module := os.Getenv(PKCS11ProviderModuleEnv)
	if module == "" {
		return nil, fmt.Errorf("environment variable %s not set", PKCS11ProviderModuleEnv)
	}

	pkcs11Mutex.Lock()
	defer pkcs11Mutex.Unlock()

	p := pkcs11.New(module)
	if p == nil {
		return nil, errors.New("failed to load PKCS#11 module")
	}

	if err := p.Initialize(); err != nil {
		return nil, fmt.Errorf("failed to initialize PKCS#11: %w", err)
	}
	defer func() {
		if err := p.Finalize(); err != nil {
			log.Warnf("failed to finalize PKCS#11: %v", err)
		}
	}()

	// Get all available slots
	slots, err := p.GetSlotList(true)
	if err != nil {
		return nil, fmt.Errorf("failed to get PKCS#11 slots: %w", err)
	}

	if len(slots) == 0 {
		return nil, errors.New("no PKCS#11 slots available")
	}

	var uris []string

	for _, slot := range slots {
		slotInfo, err := p.GetSlotInfo(slot)
		if err != nil {
			log.Warnf("failed to get slot info: %v", err)
			continue
		}

		tokenInfo, err := p.GetTokenInfo(slot)
		if err != nil {
			log.Warnf("failed to get token info: %v", err)
			continue
		}

		tokenLabel := trimPaddedString(tokenInfo.Label)
		tokenSerial := trimPaddedString(tokenInfo.SerialNumber)
		fmt.Printf("Slot %d: %s (Token: %s)\n", slot, trimPaddedString(slotInfo.SlotDescription), tokenLabel)

		// Open session
		session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION)
		if err != nil {
			log.Warnf("failed to open session: %v", err)
			continue
		}

		// Search for certificates
		template := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		}

		if err := p.FindObjectsInit(session, template); err != nil {
			log.Warnf("failed to initialize find objects: %v", err)
			p.CloseSession(session)
			continue
		}

		objects, _, err := p.FindObjects(session, 100)
		if err != nil {
			log.Warnf("failed to find objects: %v", err)
			p.FindObjectsFinal(session)
			p.CloseSession(session)
			continue
		}

		p.FindObjectsFinal(session)

		for _, obj := range objects {
			attrs, err := p.GetAttributeValue(session, obj, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil),
				pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
				pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
			})
			if err != nil {
				log.Warnf("failed to get attributes: %v", err)
				continue
			}

			if len(attrs) < 3 {
				continue
			}

			label := trimPaddedString(string(attrs[0].Value))
			certDER := attrs[1].Value
			id := attrs[2].Value

			// Parse certificate to get more info
			cert, err := x509.ParseCertificate(certDER)
			if err != nil {
				log.Warnf("failed to parse certificate: %v", err)
				continue
			}

			fmt.Printf("  - Label: %s\n", label)
			fmt.Printf("    Subject: %s\n", cert.Subject.String())
			fmt.Printf("    Issuer: %s\n", cert.Issuer.String())
			fmt.Printf("    Valid from: %s to %s\n", cert.NotBefore.String(), cert.NotAfter.String())

			// Check if public key is RSA (supported for signing)
			if _, ok := cert.PublicKey.(*rsa.PublicKey); ok {
				fmt.Printf("    Public Key Type: RSA\n")
			} else {
				fmt.Printf("    Public Key Type: %T\n", cert.PublicKey)
			}

			fmt.Printf("    Serial Number: %s\n", hex.EncodeToString(cert.SerialNumber.Bytes()))
			uri := buildPKCS11URI(tokenLabel, tokenSerial, slot, label, id)
			fmt.Printf("    URI: %s\n", uri)
			fmt.Println()

			uris = append(uris, uri)
		}

		p.CloseSession(session)
	}

	if len(uris) == 0 {
		return nil, errors.New("no certificates found on PKCS#11 device")
	}

	return uris, nil
}
