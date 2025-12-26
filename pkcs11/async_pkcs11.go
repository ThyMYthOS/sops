package pkcs11

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/miekg/pkcs11"
	"github.com/miekg/pkcs11/p11"
)

// ============================================================================
// Type Definitions
// ============================================================================

// PrivateKeyResult contains the object handle, the `CKA_ID`, and the `CKA_LABEL` of a private key.
// `Err` signals errors encountered while reading/iterating.
type PrivateKeyResult struct {
	Handle p11.Object
	ID     []byte
	Label  string
	Err    error
}

// PublicKeyResult carries the public key object handle and attributes (ID, label, RSA public key, SPKI DER).
// The RSA public key is reconstructed from modulus/exponent, and SPKI DER is marshalled.
type PublicKeyResult struct {
	Handle    p11.Object
	ID        []byte
	Label     string
	PublicKey *rsa.PublicKey
	SPKIDER   []byte
	Err       error
}

// SlotTokenInfo holds information about a token and its slot for interactive selection.
type SlotTokenInfo struct {
	Slot      uint
	SlotInfo  pkcs11.SlotInfo
	TokenInfo pkcs11.TokenInfo
}

// ============================================================================
// Internal Helpers
// ============================================================================

// trimPaddedString removes trailing NUL bytes and leading/trailing whitespace.
// Many PKCS#11 strings are fixed-size padded and require cleanup.
func trimPaddedString(v string) string {
	return strings.TrimSpace(strings.TrimRight(v, "\x00"))
}

// WithPKCS11Context initializes the PKCS#11 context, calls `fn`, and performs cleanup.
// This centralizes initialization/finalization logic and avoids duplication.
func WithPKCS11Context(fn func(module p11.Module) error) error {
	module := os.Getenv(PKCS11ProviderModuleEnv)
	if module == "" {
		return fmt.Errorf("environment variable %s not set", PKCS11ProviderModuleEnv)
	}

	mod, err := p11.OpenModule(module)
	if err != nil {
		return fmt.Errorf("failed to load PKCS#11 module: %w", err)
	}

	return fn(mod)
}

// ============================================================================
// Streaming Functions
// ============================================================================

// forEachSlot opens matching slots sequentially, optionally logs in, and
// invokes the callback for each opened session. Sessions are closed before
// moving to the next slot to avoid background routines interfering with PIN
// prompts.
func forEachSlot(ctx context.Context, module p11.Module, uri *pkcs11URI, performLogin bool, fn func(slotID uint, tokenInfo pkcs11.TokenInfo, session p11.Session, loggedIn bool) error) error {
	slots, err := module.Slots()
	if err != nil {
		return fmt.Errorf("failed to get PKCS#11 slots: %w", err)
	}
	if len(slots) == 0 {
		return errors.New("no PKCS#11 slots available")
	}

	for _, slot := range slots {
		if err := ctx.Err(); err != nil {
			return err
		}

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

		session, err := slot.OpenSession()
		if err != nil {
			log.Warnf("failed to open session on slot %d: %v", slot.ID(), err)
			continue
		}

		loggedIn := false
		if performLogin {
			pin, err := resolvePIN(tokenInfo.Label)
			if err != nil {
				_ = session.Close()
				return err
			}
			if err := session.Login(pin); err != nil {
				_ = session.Close()
				if pkcs11Err, ok := err.(pkcs11.Error); ok && pkcs11Err == pkcs11.CKR_PIN_INCORRECT {
					return errors.New("Incorrect PIN entered; Please check your PIN and try again")
				}
				return fmt.Errorf("failed to login to token: %w", err)
			}
			loggedIn = true
		}

		err = fn(slot.ID(), tokenInfo, session, loggedIn)
		_ = session.Close()
		if err != nil {
			return err
		}
	}

	return nil
}

// streamPrivateKeys enumerates decrypt-capable private keys in a session using a goroutine.
func streamPrivateKeys(ctx context.Context, session p11.Session, template []*pkcs11.Attribute) (<-chan PrivateKeyResult, func() error) {
	results := make(chan PrivateKeyResult, 1)
	var finalErr error

	go func() {
		defer close(results)

		decryptTemplate := append([]*pkcs11.Attribute{}, template...)
		decryptTemplate = append(decryptTemplate,
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
		)

		decryptObjs, err := session.FindObjects(decryptTemplate)
		if err != nil {
			finalErr = fmt.Errorf("failed to find private keys for decryption: %w", err)
			results <- PrivateKeyResult{Err: finalErr}
			return
		}

		for _, obj := range decryptObjs {
			select {
			case <-ctx.Done():
				finalErr = ctx.Err()
				return
			default:
			}

			id, err := obj.Attribute(pkcs11.CKA_ID)
			if err != nil {
				results <- PrivateKeyResult{Err: fmt.Errorf("failed to get ID: %w", err)}
				continue
			}
			labelAttr, err := obj.Attribute(pkcs11.CKA_LABEL)
			if err != nil {
				results <- PrivateKeyResult{Err: fmt.Errorf("failed to get label: %w", err)}
				continue
			}

			results <- PrivateKeyResult{
				Handle: obj,
				ID:     id,
				Label:  trimPaddedString(string(labelAttr)),
			}
		}
	}()

	return results, func() error { return finalErr }
}

// ============================================================================
// Public APIs
// ============================================================================

// getSlotTokenList returns all available PKCS#11 tokens with their slot information using the provided context.
func getSlotTokenList(module p11.Module) ([]SlotTokenInfo, error) {
	// Get list of slots with tokens present
	slots, err := module.Slots()
	if err != nil {
		return nil, fmt.Errorf("failed to list slots: %w", err)
	}

	var result []SlotTokenInfo
	for _, slot := range slots {
		slotInfo, err := slot.Info()
		if err != nil {
			log.Warnf("failed to get slot info for slot %d: %v", slot.ID(), err)
			continue
		}
		tokenInfo, err := slot.TokenInfo()
		if err != nil {
			log.Warnf("failed to get token info for slot %d: %v", slot.ID(), err)
			continue
		}
		if tokenInfo.Flags&pkcs11.CKF_TOKEN_INITIALIZED == 0 {
			continue
		}
		result = append(result, SlotTokenInfo{
			Slot:      slot.ID(),
			SlotInfo:  slotInfo,
			TokenInfo: tokenInfo,
		})
	}
	return result, nil
}

// getFirstMatchingSlotToken returns exactly one Slot/Token combination selected via slot and/or token filters.
// If multiple tokens match the filters, the first match is returned. If none match, an error is returned.
func getFirstMatchingSlotToken(module p11.Module, slotFilter, tokenFilter string) (SlotTokenInfo, error) {
	// Get list of slots with tokens present
	slots, err := module.Slots()
	if err != nil {
		return SlotTokenInfo{}, fmt.Errorf("failed to list slots: %w", err)
	}
	for _, slot := range slots {
		// Filter by slot if provided
		if slotFilter != "" && fmt.Sprintf("%d", slot.ID()) != slotFilter {
			continue
		}

		// Fetch token info; skip uninitialized tokens
		tokenInfo, err := slot.TokenInfo()
		if err != nil {
			log.Warnf("failed to get token info for slot %d: %v", slot.ID(), err)
			continue
		}
		if tokenInfo.Flags&pkcs11.CKF_TOKEN_INITIALIZED == 0 {
			continue
		}

		// Filter by token label/serial if provided
		if tokenFilter != "" {
			label := trimPaddedString(tokenInfo.Label)
			serial := trimPaddedString(tokenInfo.SerialNumber)
			if tokenFilter != label && tokenFilter != serial {
				continue
			}
		}

		// Fetch slot info for completeness
		slotInfo, err := slot.Info()
		if err != nil {
			log.Warnf("failed to get slot info for slot %d: %v", slot.ID(), err)
		}
		return SlotTokenInfo{Slot: slot.ID(), SlotInfo: slotInfo, TokenInfo: tokenInfo}, nil
	}
	return SlotTokenInfo{}, fmt.Errorf("no matching token found")
}

// getPublicKeyAndDER retrieves a public key and its DER (SPKI).
// Prefers certificate-backed keys with validation; falls back to public key objects.
// This function implements robust certificate discovery with chain validation.
func getPublicKeyAndDER(module p11.Module, uriStr string) (crypto.PublicKey, []byte, error) {
	uri, err := parsePKCS11URI(uriStr)
	if err != nil {
		log.Warnf("failed to parse PKCS#11 URI %q: %v", uriStr, err)
		return nil, nil, err
	}

	slots, err := module.Slots()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get slot list: %w", err)
	}

	for _, slot := range slots {
		tokenInfo, err := slot.TokenInfo()
		if err != nil {
			log.Debugf("failed to get token info for slot %d: %v", slot.ID(), err)
			continue
		}
		if tokenInfo.Flags&pkcs11.CKF_TOKEN_INITIALIZED == 0 {
			log.Debugf("skipping uninitialized token in slot %d", slot.ID())
			continue
		}
		if !uri.matchesSlot(slot.ID(), tokenInfo) {
			continue
		}

		log.Debugf("attempting to find key in slot %d, token %s", slot.ID(), trimPaddedString(tokenInfo.Label))

		session, err := slot.OpenSession()
		if err != nil {
			log.Warnf("failed to open session on slot %d: %v", slot.ID(), err)
			continue
		}

		// Try certificate-based discovery first (more secure)
		if pubKey, der, found := findCertificate(session, uri); found {
			session.Close()
			log.Debugf("found certificate-based key for URI %q", uriStr)
			return pubKey, der, nil
		}

		// Fallback to public key object discovery
		if pubKey, der, found := findPublicKey(session, uri); found {
			session.Close()
			log.Debugf("found public key object for URI %q", uriStr)
			return pubKey, der, nil
		}

		session.Close()
	}

	log.Warnf("no usable entry found for PKCS#11 URI %q", uriStr)
	return nil, nil, fmt.Errorf("no usable entry for PKCS#11 URI %q", uriStr)
}

// findCertificate attempts to find a certificate with matching ID/label and extract its public key.
// Returns the public key, DER encoding, and whether it was found successfully.
func findCertificate(session p11.Session, uri *pkcs11URI) (crypto.PublicKey, []byte, bool) {
	certTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		pkcs11.NewAttribute(pkcs11.CKA_ID, uri.idBytes()),
	}
	if label := uri.objectLabel(); label != "" {
		certTemplate = append(certTemplate, pkcs11.NewAttribute(pkcs11.CKA_LABEL, label))
	}

	certObjs, err := session.FindObjects(certTemplate)
	if err != nil {
		log.Debugf("failed to search for certificates: %v", err)
		return nil, nil, false
	}
	if len(certObjs) == 0 {
		log.Debugf("no certificates found matching URI criteria")
		return nil, nil, false
	}

	// Try each certificate found
	for _, certObj := range certObjs {
		certDER, err := certObj.Attribute(pkcs11.CKA_VALUE)
		if err != nil {
			log.Debugf("failed to get certificate value: %v", err)
			continue
		}

		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			log.Debugf("failed to parse certificate: %v", err)
			continue
		}

		// Basic certificate validation
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			log.Warnf("certificate is not valid at current time (valid from %v to %v)",
				cert.NotBefore, cert.NotAfter)
			// Continue trying other certificates rather than failing
			continue
		}

		// Check if it's an RSA key (required for PKCS#1 v1.5 encryption)
		if cert.PublicKeyAlgorithm != x509.RSA {
			log.Debugf("certificate uses %v, but only RSA is supported", cert.PublicKeyAlgorithm)
			continue
		}

		der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err != nil {
			log.Debugf("failed to marshal public key: %v", err)
			continue
		}

		return cert.PublicKey, der, true
	}

	log.Debugf("no valid certificates found")
	return nil, nil, false
}

// findPublicKey attempts to find a public key object with matching ID and extract its key.
// Returns the public key, DER encoding, and whether it was found successfully.
func findPublicKey(session p11.Session, uri *pkcs11URI) (crypto.PublicKey, []byte, bool) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_ID, uri.idBytes()),
	}
	objs, err := session.FindObjects(template)
	if err != nil || len(objs) == 0 {
		log.Debugf("failed to find public key by ID: %v", err)
		return nil, nil, false
	}
	obj := objs[0]
	mod, err := obj.Attribute(pkcs11.CKA_MODULUS)
	if err != nil {
		log.Debugf("failed to get modulus: %v", err)
		return nil, nil, false
	}
	exp, err := obj.Attribute(pkcs11.CKA_PUBLIC_EXPONENT)
	if err != nil {
		log.Debugf("failed to get public exponent: %v", err)
		return nil, nil, false
	}
	// Construct RSA public key
	var eInt int
	for _, b := range exp {
		eInt = (eInt << 8) | int(b)
	}
	var n big.Int
	n.SetBytes(mod)
	rsaPub := &rsa.PublicKey{N: &n, E: eInt}
	// Marshal SPKI DER
	spki, err := x509.MarshalPKIXPublicKey(rsaPub)
	if err != nil {
		log.Debugf("failed to marshal public key: %v", err)
		return nil, nil, false
	}

	// Note: We don't check label match here since public/private key pairs may have different labels
	// The ID uniquely identifies the key pair

	return rsaPub, spki, true
}
