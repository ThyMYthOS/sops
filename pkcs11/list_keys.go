package pkcs11

import (
	"context"
	"errors"
	"fmt"

	"github.com/miekg/pkcs11"
	"github.com/miekg/pkcs11/p11"
)

// ListKeysCommand is a command that lists all available PKCS#11 keys and certificates.
type ListKeysCommand struct{}

// Execute runs the list keys command.
// It prints out all available private keys on the PKCS#11 device.
func (cmd *ListKeysCommand) Execute() error {
	fmt.Println("Available PKCS#11 Private Keys:")
	fmt.Println()

	var foundCount int

	err := WithPKCS11Context(func(module p11.Module) error {
		dummyURI := &pkcs11URI{raw: "pkcs11:", attrs: make(map[string]string)}
		ctx := context.Background()

		currentToken := ""

		err := forEachSlot(ctx, module, dummyURI, true, func(slotID uint, tokenInfo pkcs11.TokenInfo, session p11.Session, _ bool) error {
			tokenLabel := trimPaddedString(tokenInfo.Label)
			tokenSerial := trimPaddedString(tokenInfo.SerialNumber)
			tokenInfoStr := fmt.Sprintf("%s (%s)", tokenLabel, tokenSerial)

			if tokenInfoStr != currentToken {
				if currentToken != "" {
					fmt.Println() // Add blank line between different tokens
				}
				fmt.Printf("Token: %s\n", tokenInfoStr)
				currentToken = tokenInfoStr
			}

			privCh, waitPriv := streamPrivateKeys(ctx, session, []*pkcs11.Attribute{})
			defer func() { _ = waitPriv() }()

			for privRes := range privCh {
				if privRes.Err != nil {
					continue
				}

				idHex := fmt.Sprintf("%x", privRes.ID)
				// Pad to 8 characters (4 bytes) but allow longer IDs
				if len(idHex) < 8 {
					fmt.Printf("  %8s  %s\n", idHex, privRes.Label)
				} else {
					fmt.Printf("  %s  %s\n", idHex, privRes.Label)
				}

				foundCount++
			}

			return nil
		})

		if err != nil {
			return err
		}

		if foundCount == 0 {
			return errors.New("no private keys found on PKCS#11 device")
		}
		return nil
	})

	if err != nil {
		return fmt.Errorf("failed to list PKCS#11 private keys: %w", err)
	}

	fmt.Printf("\nFound %d private key(s) total.\n", foundCount)
	return nil
}

// NewListKeysCommand creates a new ListKeysCommand.
func NewListKeysCommand() *ListKeysCommand {
	return &ListKeysCommand{}
}
