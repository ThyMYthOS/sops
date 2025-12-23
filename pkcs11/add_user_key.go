package pkcs11

import (
	"bufio"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// AddUserKeyCommand selects a PKCS#11 certificate and writes it into .sops.yaml for offline encryption.
// It ensures that a matching private key is available on the token (may require PIN).
type AddUserKeyCommand struct {
	URI    string
	Result *AddUserKeyResult
}

// AddUserKeyResult carries the selected PKCS#11 entry for config update.
type AddUserKeyResult struct {
	URI  string
	Cert string
}

// Run performs selection and validation and returns the config entry (without writing).
func (cmd *AddUserKeyCommand) Run() (*AddUserKeyResult, error) {
	uri := strings.TrimSpace(cmd.URI)
	if uri == "" {
		selected, err := selectURIFromDevice()
		if err != nil {
			return nil, err
		}
		uri = selected
	}

	if err := EnsurePrivateKeyAvailable(uri); err != nil {
		return nil, fmt.Errorf("private key check failed for %s: %w", uri, err)
	}

	_, certDER, err := GetPublicKeyAndCert(uri)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch certificate for %s: %w", uri, err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	res := &AddUserKeyResult{URI: uri, Cert: string(certPEM)}
	cmd.Result = res
	return res, nil
}

// Execute runs the command and returns the result.
func (cmd *AddUserKeyCommand) Execute() error {
	_, err := cmd.Run()
	return err
}

func selectURIFromDevice() (string, error) {
	uris, err := ListAvailableKeys()
	if err != nil {
		return "", err
	}
	if len(uris) == 0 {
		return "", fmt.Errorf("no PKCS#11 certificates found")
	}

	fmt.Println("Available PKCS#11 certificates:")
	for i, uri := range uris {
		fmt.Printf("%d) %s\n", i+1, uri)
	}
	fmt.Printf("Select a certificate [1-%d]: ", len(uris))

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("failed to read selection: %w", err)
	}
	choice, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || choice < 1 || choice > len(uris) {
		return "", fmt.Errorf("invalid selection")
	}

	return uris[choice-1], nil
}

// NewAddUserKeyCommand constructs the command.
func NewAddUserKeyCommand(uri string) *AddUserKeyCommand {
	return &AddUserKeyCommand{URI: uri}
}
