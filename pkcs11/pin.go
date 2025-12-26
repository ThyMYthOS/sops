package pkcs11

import (
	"fmt"
	"os"

	"golang.org/x/term"
)

// resolvePIN reads a PIN from environment or interactively (without echo) if none is set.
func resolvePIN(tokenLabel string) (string, error) {
	if pin := os.Getenv(PKCS11PinEnv); pin != "" {
		return pin, nil
	}
	// When no env PIN is set, read from stdin without echo.
	return promptForPIN(tokenLabel)
}

// promptForPIN prompts the user to enter a PIN for the PKCS#11 token.
func promptForPIN(tokenLabel string) (string, error) {
	for {
		fmt.Printf("Enter PIN for token '%s': ", tokenLabel)
		stdinPIN, err := term.ReadPassword(int(os.Stdin.Fd())) // FIXME CTRL+C should abort
		fmt.Println()
		if err != nil {
			return "", fmt.Errorf("failed to read PIN: %w", err)
		}
		pin := string(stdinPIN)
		if pin != "" {
			return pin, nil
		}
	}
}
