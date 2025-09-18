# vault-eth-signer-plugin

A secure HashiCorp Vault plugin for signing Ethereum transactions without exposing private keys.

## Features

- 🔐 **Secure Key Storage**: Private keys are stored encrypted within Vault and never exposed
- ✅ **Input Validation**: Comprehensive validation of all inputs including cryptographic validation of private keys
- 🛡️ **Modern Ethereum Support**: EIP-155 and EIP-1559 transaction support with automatic signer selection
- 🔍 **Transaction Validation**: Built-in security checks for gas limits, prices, and transaction structure
- 📝 **Audit Logging**: Detailed logging for security monitoring and debugging
- 🚫 **Information Protection**: Sanitized error messages prevent sensitive data leakage

## Security

This plugin implements multiple layers of security:

- Cryptographic validation of private keys
- Input sanitization and validation
- Modern Ethereum transaction signing (EIP-155/EIP-1559)
- Transaction security validation
- Sanitized error handling

See [SECURITY.md](SECURITY.md) for detailed security considerations and best practices.

## Installation

1. Build the plugin:
   ```bash
   go build -o vault-eth-signer cmd/main.go
   ```

2. Install in Vault's plugin directory and register the plugin with Vault.

## Usage

### Store a Private Key

```bash
vault write vault-eth-signer/keys/my-key \
    private_key="0x1234567890abcdef..."
```

### Sign a Transaction

```bash
vault write vault-eth-signer/sign-transaction \
    key_name="my-key" \
    raw_transaction="0x..."
```

## API Reference

### `keys/{name}` - Key Management

**Parameters:**
- `name` (string, required): Key identifier (alphanumeric, hyphens, underscores only, max 64 chars)
- `private_key` (string, required): 64-character hex string, optionally prefixed with "0x"

**Operations:**
- `POST/PUT`: Create or update a private key
- `GET`: Get key metadata (does not return the private key)

### `sign-transaction` - Transaction Signing

**Parameters:**
- `key_name` (string, required): Name of the stored key to use
- `raw_transaction` (string, required): Raw unsigned transaction in hex format

**Returns:**
- `signed_transaction`: The signed transaction in hex format
- `transaction_hash`: The transaction hash

## License

This project is licensed under the terms specified in the repository.
