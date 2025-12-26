package pkcs11

import (
	"encoding/base64"
	"fmt"

	"github.com/miekg/pkcs11/p11"
)

// CompleteURICommand handles completing a PKCS#11 URI with the public key.
type CompleteURICommand struct {
	uri string
}

// NewCompleteURICommand creates a new CompleteURICommand.
func NewCompleteURICommand(uri string) *CompleteURICommand {
	return &CompleteURICommand{
		uri: uri,
	}
}

// CompleteURIResult holds the result of the URI completion.
type CompleteURIResult struct {
	URI string
}

// Run executes the command to complete the URI with the public key.
func (c *CompleteURICommand) Run() (*CompleteURIResult, error) {
	var pubKeyDER []byte

	if err := WithPKCS11Context(func(module p11.Module) error {
		_, der, err := getPublicKeyAndDER(module, c.uri)
		if err != nil {
			return fmt.Errorf("failed to fetch public key for %s: %w", c.uri, err)
		}
		pubKeyDER = der
		return nil
	}); err != nil {
		return nil, err
	}

	keyBase64 := base64.StdEncoding.EncodeToString(pubKeyDER)
	completeURI := c.uri + ";" + VendorPubKeyAttr + "=" + keyBase64

	res := &CompleteURIResult{URI: completeURI}
	return res, nil
}
