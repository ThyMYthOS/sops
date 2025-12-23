package pkcs11

import (
	"fmt"
)

// ListKeysCommand is a command that lists all available PKCS#11 keys and certificates.
type ListKeysCommand struct{}

// Execute runs the list keys command.
// It prints out all available keys and certificates on the PKCS#11 device.
func (cmd *ListKeysCommand) Execute() error {
	fmt.Println("Available PKCS#11 Keys and Certificates:")
	fmt.Println()

	uris, err := ListAvailableKeys()
	if err != nil {
		return fmt.Errorf("failed to list PKCS#11 keys: %w", err)
	}

	fmt.Printf("Found %d certificate(s):\n\n", len(uris))
	for i, uri := range uris {
		fmt.Printf("%d. %s\n", i+1, uri)
	}

	return nil
}

// NewListKeysCommand creates a new ListKeysCommand.
func NewListKeysCommand() *ListKeysCommand {
	return &ListKeysCommand{}
}
