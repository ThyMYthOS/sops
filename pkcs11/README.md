# PKCS#11 Support in SOPS

This document describes how to use PKCS#11 hardware tokens with SOPS for key management.

## Overview

The PKCS#11 module allows SOPS to encrypt and decrypt secrets using RSA keys stored on PKCS#11 compatible hardware tokens (such as smartcards, USB tokens, or HSMs).

### Key Design Points

- **Encryption without card**: Encryption uses the RSA public key from the certificate (stored in metadata) and does NOT require the PKCS#11 device to be present.
- **Decryption with card**: Decryption requires the PKCS#11 device to be present, uses the private key on the token, and requires PIN authentication.
- **Hybrid approach**: Certificate is stored in file metadata for offline encryption; private key remains protected on the hardware token.

## Setup

### 1. Install PKCS#11 Driver

Install the PKCS#11 driver/module for your hardware token on your system. This is usually provided by the token manufacturer.

Common drivers:
- **OpenSC**: `sudo apt-get install opensc` (for smartcards)
- **YubiKey**: Official Yubico drivers
- **Thales Luna**: HSM-specific drivers

### 2. Set Environment Variable

Set the `PKCS11_PROVIDER_MODULE` environment variable to point to your PKCS#11 library:

```bash
# For OpenSC
export PKCS11_PROVIDER_MODULE=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so

# For YubiKey
export PKCS11_PROVIDER_MODULE=/usr/lib/libykcs11.so

# For macOS with OpenSC
export PKCS11_PROVIDER_MODULE=/usr/local/lib/opensc-pkcs11.so
```

### 3. Configure PIN (Optional)

For non-interactive workflows (CI/CD, automation), you can provide the PIN via environment variables:

```bash
# Primary PIN variable
export PKCS11_PIN=1234
```

PIN resolution order:
1. `PKCS11_PIN` (highest priority)
2. Interactive prompt (if variable is not set)

### 4. List Available Keys

To see all available keys and certificates on your PKCS#11 device:

```bash
sops pkcs11 list-keys
```

This command will display PKCS#11 URIs (RFC 7512 format) for all certificates on connected PKCS#11 devices.

### 5. Store Certificate in .sops.yaml (Recommended)

To avoid storing the certificate in every encrypted file, store it once in your `.sops.yaml`:

```bash
sops pkcs11 set-cert --uri "pkcs11:token=MyToken;object=my-key;type=cert"
```

You will be prompted to select a key if `--uri` is omitted. The command verifies that the matching private key is present (PIN may be required) and writes the PEM certificate compactly into `.sops.yaml`.

## Key Identification

SOPS uses RFC 7512 PKCS#11 URIs to identify keys. A PKCS#11 URI includes attributes such as:

- `token` - Token label
- `serial` - Token serial number
- `slot-id` - Slot identifier
- `object` - Certificate/key object label
- `id` - CKA_ID in hex format
- `type` - Object type (cert, public, private)

Example URI:
```
pkcs11:token=MyToken;serial=1234567890;object=my-key;id=01;type=cert
```

For backward compatibility, plain labels are automatically converted to URIs with the format `pkcs11:object=<label>`.

## Usage

### Configuration

Add PKCS#11 keys to your `.sops.yaml` configuration file using PKCS#11 URIs:

```yaml
creation_rules:
  - path_regex: .*
    pkcs11:
      - uri: "pkcs11:token=MyToken;object=my-signing-key;type=cert"
        cert: |-
          -----BEGIN CERTIFICATE-----
          ...
          -----END CERTIFICATE-----
      - uri: "pkcs11:token=MyToken;object=my-encryption-key;type=cert"
        cert: |-
          -----BEGIN CERTIFICATE-----
          ...
          -----END CERTIFICATE-----
```

Or using key groups:

```yaml
creation_rules:
  - path_regex: .*
    key_groups:
      - pkcs11:
          - uri: "pkcs11:token=MyToken;object=my-key;type=cert"
            cert: |-
              -----BEGIN CERTIFICATE-----
              ...
              -----END CERTIFICATE-----
```

**Note**: You can also use plain labels for backward compatibility. They will be automatically converted to `pkcs11:object=<label>` format:

```yaml
creation_rules:
  - path_regex: .*
    pkcs11:
      - my-signing-key  # Converted to pkcs11:object=my-signing-key
```

### Encrypting Files

To encrypt a file"pkcs11:token=MyToken;object=my-key;type=cert" PKCS#11 keys specified in config:

```bash
sops -e secrets.yaml
```

Or specify keys directly:

```bash
sops -e --pkcs11 my-key secrets.yaml
```

### Decrypting Files

To decrypt a file (requires PKCS#11 device to be present):

```bash
sops -d secrets.yaml.enc
```

The decryption process will:
1. Read the encrypted file and extract the wrapped data key
2. Access the PKCS#11 device using the URI to locate the private key
3. Prompt for PIN (or use `PKCS11_PIN` environment variable)
4. Use the private key on the token to unwrap the data key via RSA decryption
5. Use the unwrapped data key to decrypt the file contents

## How It Works

### Encryption Process

1. The certificate (containing the RSA public key) is read from the file metadata
2. A random data encryption key (DEK) is generated
3. The DEK is encrypted using RSA PKCS#1 v1.5 with the public key from the certificate
4. The encrypted DEK is base64-encoded and stored in the file metadata
5. The file contents are encrypted using the DEK

**Important**: Encryption is performed entirely offline and does not require access to the PKCS#11 device.

### Decryption Process

1. The PKCS#11 device is accessed using the URI specified in the file metadata
2. The private key corresponding to the certificate is located on the token (by matching CKA_ID)
3. User authentication is performed (PIN prompt or environment variable)
4. The encrypted DEK is decrypted using RSA PKCS#1 v1.5 with the private key on the token
5. The file contents are decrypted using the recovered DEK

**ImRSA Encryption**: Uses RSA PKCS#1 v1.5 to wrap the data encryption key. The wrapped key is stored in the file metadata.
- **Private Key Protection**: The private key never leaves the PKCS#11 device. All RSA decryption operations are performed on the token.
- **Certificate Storage**: The certificate (containing the public key) is stored in the file metadata, enabling offline encryption without the device.
- **Hardware Protection**: Private keys on the PKCS#11 device are protected by PIN authentication and hardware security features.
- **PIN Security**: For production use, avoid storing PINs in environment variables. Use interactive prompts or secure secret management systems

- **Key Derivation**: The AES encryption key is derived from the public key. This means the key material never needs to leave the PKCS#11 device.
- **No Private Key Usage**: The implementation does NOT use the private key for encryption/decryption operations, only the public key.
- **Hardware Protection**: Private keys on the PKCS#11 device are protected by the device itself (PIN, biometrics, etc.).

## Troubleshooting

### Module Not Found

If you get "failed to load PKCS#11 module":
- Ensure `PKCS11_PROVIDER_MODULE` is set correctly
- Verify the library file exists: `ls -la $PKCS11_PROVIDER_MODULE`
- Check that the library is compatible with your system

### No Slots Available

If you get "no PKCS#11 slots available":
- Ensure your hardware tnot found" or similar errors:
- Use `sops pkcs11 list-keys` to see available certificates and their URIs
- Verify you're using the correct PKCS#11 URI
- Ensure the token is properly initialized and contains the certificate
- Check that the CKA_ID matches between the certificate and private key on the token

### Certificate Not Found

If you get "certificate with label 'X' not found":
- Use `sops pkcs11 list-keys` to see available certificates
- Check that you're using the correct label

### Example 1: Multiple Keys with URIs

```yaml
creation_rules:
  - path_regex: .*
    key_groups:
      - pkcs11:
          - "pkcs11:token=MyToken;serial=123456;object=backup-key;id=01;type=cert"
          - "pkcs11:token=MyToken;serial=123456;object=primary-key;id=02;type=cert"
```

### Example 2: Multiple Keys

```yaml
creation_rules:
  - path_regex: .*
    key_groups:
      - pkcs11:
          - backup-key
          - primary-key
```

This allows decryption with either key, providing redundancy.

## Advanced Usage

### Using with Key Services

PKCS#11 keys can be combined with other key types in key groups for flexible key management:

```yaml
key_groups:
  - pkcs11:
      - "pkcs11:token=MyToken;object=hardware-key;type=cert"
    age:
      - age1234567890abcdef
    pgp:
      - ABCD1234
```

This allows decryption with any of the specified keys.

## Testing

### SoftHSM for Development

For development and testing, you can use SoftHSMv2 to simulate a hardware token:

```bash
# Install SoftHSM
sudo apt-get install softhsm2 opensc

# Initialize a token
mkdir -p ~/.softhsm/tokens
echo "directories.tokendir = $HOME/.softhsm/tokens" > ~/.softhsm/softhsm2.conf
export SOFTHSM2_CONF=~/.softhsm/softhsm2.conf
softhsm2-util --init-token --slot 0 --label test-token --so-pin 5678 --pin 1234

# Generate RSA key pair
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 \
  --keypairgen --key-type rsa:2048 --label test-key --id 01

# Generate and import certificate
openssl req -new -x509 -days 365 -subj "/CN=Test Key" \
  -newkey rsa:2048 -nodes -keyout /tmp/test.key -out /tmp/test.crt
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 \
  --write-object /tmp/test.crt --type cert --id 01 --label test-key

# Configure SOPS to use SoftHSM
export PKCS11_PROVIDER_MODULE=/usr/lib/softhsm/libsofthsm2.so
export PKCS11_PIN=1234

# List keys
sops pkcs11 list-keys
```

### GitHub Actions Workflow

The repository includes a CI workflow that tests PKCS#11 integration with SoftHSM. The workflow runs automatically when files in the `pkcs11/` directory change.

To test the workflow locally, you can use [act](https://github.com/nektos/act) or the [gh-act extension](https://github.com/nektos/gh-act):

```bash
# Install gh-act extension
gh extension install https://github.com/nektos/gh-act

# Run the PKCS11 workflow locally
gh act -W .github/workflows/pkcs11.yml

# Or with act directly
act -W .github/workflows/pkcs11.yml
```

## Limitations and Current Status

- **Algorithm**: Currently supports RSA PKCS#1 v1.5 for key wrapping
- **Key Types**: Only RSA keys are supported (2048-bit or higher recommended)
- **PIN Entry**: Supports environment variables (`PKCS11_PIN`, `PKCS11_TEST_PIN`) and interactive prompts
- **URI Support**: Full RFC 7512 PKCS#11 URI support with backward compatibility for plain labels

## References

- [RFC 7512: PKCS#11 URI Scheme](https://tools.ietf.org/html/rfc7512)
- [PKCS#11 Specification](http://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/os/pkcs11-base-v2.40-os.html)
- [miekg/pkcs11 Go Library](https://github.com/miekg/pkcs11)
- [OpenSC Documentation](https://github.com/OpenSC/OpenSC/wiki)
