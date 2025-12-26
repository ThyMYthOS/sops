package pkcs11

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/miekg/pkcs11"
	"github.com/miekg/pkcs11/p11"
	"golang.org/x/term"
)

// SelectKeyCommand handles the selection of a PKCS#11 key.
type SelectKeyCommand struct {
	slot  string
	token string
}

// NewSelectKeyCommand creates a new SelectKeyCommand.
func NewSelectKeyCommand(slot, token string) *SelectKeyCommand {
	return &SelectKeyCommand{
		slot:  slot,
		token: token,
	}
}

// SelectKeyResult holds the result of the key selection.
type SelectKeyResult struct {
	URI string
}

// Run executes the command to select and print a PKCS#11 key URI.
func (c *SelectKeyCommand) Run() (*SelectKeyResult, error) {
	// Open a session on the selected slot and perform certificate selection interactively
	var uri string
	var pubKeyDER []byte
	if err := WithPKCS11Context(func(module p11.Module) error {
		var slotToken SlotTokenInfo
		if c.slot == "" && c.token == "" {
			// If no filters provided, list all tokens first and let user select one
			sel, err := interactiveSelectSlotToken(module)
			if err != nil {
				return err
			}
			slotToken = sel
		} else {
			// Else resolve exactly one token via async_pkcs11 helpers
			sel, err := getFirstMatchingSlotToken(module, c.slot, c.token)
			if err != nil {
				return err
			}
			slotToken = sel
		}

		u, err := interactiveSelectKeyURI(module, slotToken.Slot)
		if err != nil {
			return err
		}
		uri = u

		_, der, err := getPublicKeyAndDER(module, uri)
		if err != nil {
			return fmt.Errorf("failed to fetch public key for %s: %w", uri, err)
		}
		pubKeyDER = der
		return nil
	}); err != nil {
		return nil, err
	}

	keyBase64 := base64.StdEncoding.EncodeToString(pubKeyDER)

	res := &SelectKeyResult{URI: uri + ";" + VendorPubKeyAttr + "=" + keyBase64}
	return res, nil
}

// interactiveSelectSlotToken returns a single Slot/Token combination.
func interactiveSelectSlotToken(module p11.Module) (SlotTokenInfo, error) {
	tokens, err := getSlotTokenList(module)
	if err != nil {
		return SlotTokenInfo{}, err
	}

	if len(tokens) == 0 {
		return SlotTokenInfo{}, fmt.Errorf("no pkcs#11 tokens found")
	} else if len(tokens) == 1 {
		return tokens[0], nil
	}

	// Display available tokens
	fmt.Println("Available PKCS#11 tokens:")
	for i, t := range tokens {
		tokenLabel := trimPaddedString(t.TokenInfo.Label)
		slotDesc := trimPaddedString(t.SlotInfo.SlotDescription)
		fmt.Printf("%d: Slot %d - %s (Token: %s)\n", i+1, t.Slot, slotDesc, tokenLabel)
	}

	// Ask user to select a token
	fmt.Print("Select a token (1-" + fmt.Sprintf("%d", len(tokens)) + "): ")
	var selection int
	if _, err := fmt.Scanf("%d", &selection); err != nil || selection < 1 || selection > len(tokens) {
		return SlotTokenInfo{}, fmt.Errorf("invalid selection")
	}
	return tokens[selection-1], nil
}

func interactiveSelectKeyURI(module p11.Module, slot uint) (string, error) {
	// Create URI filter for the specific slot/token
	uri := &pkcs11URI{raw: "pkcs11:", attrs: make(map[string]string)}
	uri.attrs["slot-id"] = fmt.Sprintf("%d", slot)

	var selectedURI string
	ctx := context.Background()
	stopErr := errors.New("selected key")

	err := forEachSlot(ctx, module, uri, true, func(slotID uint, tokenInfo pkcs11.TokenInfo, session p11.Session, _ bool) error {
		if slotID != slot {
			return nil
		}

		tokenLabel := trimPaddedString(tokenInfo.Label)
		tokenSerial := trimPaddedString(tokenInfo.SerialNumber)

		privCh, waitPriv := streamPrivateKeys(ctx, session, []*pkcs11.Attribute{})
		defer func() { _ = waitPriv() }()

		for privRes := range privCh {
			if privRes.Err != nil {
				log.Warnf("entry error: %v", privRes.Err)
				continue
			}

			keyURI := buildPKCS11URI(tokenLabel, tokenSerial, privRes.Label, privRes.ID, "private")

			fmt.Printf("  - ID:    %s\n", hex.EncodeToString(privRes.ID))
			fmt.Printf("    Label: %s\n", privRes.Label)
			fmt.Print("Select this key? (y/N): ")
			oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
			if err != nil {
				return fmt.Errorf("failed to set raw mode: %w", err)
			}
			b := make([]byte, 1)
			_, err = os.Stdin.Read(b)
			term.Restore(int(os.Stdin.Fd()), oldState)
			if err != nil {
				return fmt.Errorf("failed to read input: %w", err)
			}
			choice := strings.ToLower(string(b))
			fmt.Println(string(b)) // echo the key
			if choice == "y" {
				selectedURI = keyURI
				return stopErr
			}
		}

		return nil
	})

	if err != nil && !errors.Is(err, stopErr) {
		return "", err
	}

	if selectedURI == "" {
		return "", fmt.Errorf("no private key selected")
	}

	return selectedURI, nil
}
