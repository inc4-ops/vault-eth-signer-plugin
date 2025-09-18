package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strings"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/hashicorp/vault/sdk/plugin"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/core/types"
)

// validateKeyName validates that the key name follows security best practices
func validateKeyName(name string) error {
	if name == "" {
		return errors.New("key name cannot be empty")
	}
	if len(name) > 64 {
		return errors.New("key name too long (max 64 characters)")
	}
	// Only allow alphanumeric characters, hyphens, and underscores
	matched, _ := regexp.MatchString("^[a-zA-Z0-9_-]+$", name)
	if !matched {
		return errors.New("key name contains invalid characters (only alphanumeric, hyphens, and underscores allowed)")
	}
	return nil
}

// validateHexString validates that a string is valid hexadecimal
func validateHexString(hexStr string) error {
	// Remove 0x prefix if present
	cleanHex := strings.TrimPrefix(hexStr, "0x")
	
	// Check if it's valid hex
	matched, _ := regexp.MatchString("^[0-9a-fA-F]*$", cleanHex)
	if !matched {
		return errors.New("invalid hexadecimal characters")
	}
	
	// Check if length is even (valid hex encoding)
	if len(cleanHex)%2 != 0 {
		return errors.New("invalid hex encoding: odd length")
	}
	
	return nil
}

// validatePrivateKey validates that the private key is cryptographically valid
func validatePrivateKey(privateKeyBytes []byte) error {
	if len(privateKeyBytes) != 32 {
		return fmt.Errorf("invalid private key length: expected 32 bytes, got %d", len(privateKeyBytes))
	}
	
	// Check that the private key is not zero
	allZero := true
	for _, b := range privateKeyBytes {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return errors.New("private key cannot be all zeros")
	}
	
	// Check that the private key is within the valid range for secp256k1
	privateKeyBigInt := new(big.Int).SetBytes(privateKeyBytes)
	// secp256k1 curve order
	secp256k1Order := crypto.S256().Params().N
	if privateKeyBigInt.Cmp(secp256k1Order) >= 0 {
		return errors.New("private key exceeds secp256k1 curve order")
	}
	
	// Try to convert to ECDSA to ensure it's valid
	_, err := crypto.ToECDSA(privateKeyBytes)
	if err != nil {
		return fmt.Errorf("invalid private key: %w", err)
	}
	
	return nil
}

// validateTransactionInput validates transaction input parameters
func validateTransactionInput(rawTxHex, keyName string) error {
	if keyName == "" {
		return errors.New("key name cannot be empty")
	}
	if err := validateKeyName(keyName); err != nil {
		return fmt.Errorf("invalid key name: %w", err)
	}
	
	if rawTxHex == "" {
		return errors.New("raw transaction cannot be empty")
	}
	
	// Validate hex format
	if err := validateHexString(rawTxHex); err != nil {
		return fmt.Errorf("invalid transaction hex: %w", err)
	}
	
	// Check for reasonable transaction size limits (typical Ethereum tx is < 100KB)
	cleanHex := strings.TrimPrefix(rawTxHex, "0x")
	if len(cleanHex) > 200000 { // ~100KB in hex
		return errors.New("transaction too large")
	}
	
	return nil
}

// sanitizeError removes sensitive information from error messages
func sanitizeError(err error, message string) error {
	if err == nil {
		return nil
	}
	// Log the original error for debugging but return a sanitized version
	return fmt.Errorf("%s: operation failed", message)
}

type backend struct {
	*framework.Backend
	logger hclog.Logger
}

func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := &backend{
		logger: conf.Logger,
	}
	b.Backend = &framework.Backend{
		Help: strings.TrimSpace(`
		The Ethereum Transaction Signer plugin allows for signing Ethereum
		transactions without exposing private keys.
		`),
		Paths: framework.PathAppend(
			[]*framework.Path{
				b.pathKeys(),
				b.pathSignTransaction(),
			},
		),
		BackendType: logical.TypeLogical,
	}
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *backend) pathKeys() *framework.Path {
	return &framework.Path{
		Pattern: "keys/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeString,
				Description: "Name of the key (alphanumeric, hyphens, and underscores only, max 64 chars)",
				Required:    true,
			},
			"private_key": {
				Type:        framework.TypeString,
				Description: "Ethereum private key in hexadecimal format (64 hex characters, optionally prefixed with 0x)",
				Required:    true,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.handleKeyCreate,
				Summary:  "Create a new Ethereum private key",
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.handleKeyCreate,
				Summary:  "Update an existing Ethereum private key",
			},
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.handleKeyRead,
				Summary:  "Get metadata about a stored key (does not return the private key)",
			},
		},
		ExistenceCheck: b.handleExistenceCheck,
		HelpSynopsis:    "Manage Ethereum private keys securely",
		HelpDescription: "Create, update, and read Ethereum private keys. Private keys are stored encrypted and never returned in responses.",
	}
}

func (b *backend) handleExistenceCheck(ctx context.Context, req *logical.Request, data *framework.FieldData) (bool, error) {
	b.logger.Debug("handleExistenceCheck called", "path", req.Path)
	
	name, ok := data.GetOk("name")
	if !ok {
		return false, errors.New("name not provided")
	}
	
	nameStr, ok := name.(string)
	if !ok {
		return false, errors.New("name must be a string")
	}
	
	if err := validateKeyName(nameStr); err != nil {
		return false, fmt.Errorf("invalid key name: %w", err)
	}
	
	entry, err := req.Storage.Get(ctx, "keys/"+nameStr)
	if err != nil {
		b.logger.Error("Error checking if key exists", "error", err)
		return false, sanitizeError(err, "failed to check key existence")
	}

	return entry != nil, nil
}

func (b *backend) handleKeyCreate(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	b.logger.Debug("handleKeyCreate called", "path", req.Path)
	
	name, ok := data.GetOk("name")
	if !ok {
		b.logger.Error("name not provided")
		return nil, errors.New("name not provided")
	}
	
	nameStr, ok := name.(string)
	if !ok {
		b.logger.Error("name must be a string")
		return nil, errors.New("name must be a string")
	}

	if err := validateKeyName(nameStr); err != nil {
		b.logger.Error("Invalid key name", "error", err)
		return nil, err
	}

	privateKey, ok := data.GetOk("private_key")
	if !ok {
		b.logger.Error("private_key not provided")
		return nil, errors.New("private_key not provided")
	}
	
	privateKeyStr, ok := privateKey.(string)
	if !ok {
		b.logger.Error("private_key must be a string")
		return nil, errors.New("private_key must be a string")
	}

	// Validate hex format first
	if err := validateHexString(privateKeyStr); err != nil {
		b.logger.Error("Invalid private key hex format", "error", err)
		return nil, fmt.Errorf("invalid private key format: %w", err)
	}

	// Remove '0x' prefix if present and decode
	privateKeyStr = strings.TrimPrefix(privateKeyStr, "0x")
	privateKeyBytes, err := hex.DecodeString(privateKeyStr)
	if err != nil {
		b.logger.Error("Failed to decode private key hex", "error", err)
		return nil, fmt.Errorf("invalid private key format: %w", err)
	}

	// Comprehensive private key validation
	if err := validatePrivateKey(privateKeyBytes); err != nil {
		b.logger.Error("Private key validation failed", "error", err)
		return nil, err
	}

	// Store the private key
	entry := &logical.StorageEntry{
		Key:   "keys/" + nameStr,
		Value: privateKeyBytes,
	}

	if err := req.Storage.Put(ctx, entry); err != nil {
		b.logger.Error("Failed to store private key", "error", err)
		return nil, sanitizeError(err, "failed to store key")
	}

	b.logger.Info("Successfully stored private key", "name", nameStr)

	return &logical.Response{
		Data: map[string]interface{}{
			"success": true,
		},
	}, nil
}

func (b *backend) handleKeyRead(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
    b.logger.Debug("handleKeyRead called", "path", req.Path)

    name, ok := data.GetOk("name")
    if !ok {
        return nil, errors.New("name not provided")
    }
    
    nameStr, ok := name.(string)
    if !ok {
        return nil, errors.New("name must be a string")
    }

    if err := validateKeyName(nameStr); err != nil {
        return nil, fmt.Errorf("invalid key name: %w", err)
    }

    entry, err := req.Storage.Get(ctx, "keys/"+nameStr)
    if err != nil {
        b.logger.Error("Failed to retrieve key", "error", err)
        return nil, sanitizeError(err, "failed to retrieve key")
    }
    if entry == nil {
        return nil, nil
    }

    // Return metadata only - never expose the actual private key
    return &logical.Response{
        Data: map[string]interface{}{
            "name":       nameStr,
            "key_exists": true,
            // Removed key_length to avoid information leakage
        },
    }, nil
}

func (b *backend) pathSignTransaction() *framework.Path {
	return &framework.Path{
		Pattern: "sign-transaction",
		Fields: map[string]*framework.FieldSchema{
			"raw_transaction": {
				Type:        framework.TypeString,
				Description: "The raw unsigned transaction in hexadecimal format (optionally prefixed with 0x)",
				Required:    true,
			},
			"key_name": {
				Type:        framework.TypeString,
				Description: "The name of the stored private key to use for signing",
				Required:    true,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.signTransaction,
				Summary:  "Sign an Ethereum transaction using a stored private key",
			},
		},
		HelpSynopsis:    "Sign an Ethereum transaction securely",
		HelpDescription: "Sign an Ethereum transaction using a stored private key. Supports both legacy and EIP-1559 transactions with automatic signer selection.",
	}
}

func (b *backend) signTransaction(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	// Safe type assertions with validation
	rawTxData, ok := data.GetOk("raw_transaction")
	if !ok {
		return nil, errors.New("raw_transaction not provided")
	}
	rawTxHex, ok := rawTxData.(string)
	if !ok {
		return nil, errors.New("raw_transaction must be a string")
	}

	keyNameData, ok := data.GetOk("key_name")
	if !ok {
		return nil, errors.New("key_name not provided")
	}
	keyName, ok := keyNameData.(string)
	if !ok {
		return nil, errors.New("key_name must be a string")
	}

	// Validate inputs
	if err := validateTransactionInput(rawTxHex, keyName); err != nil {
		b.logger.Error("Invalid transaction input", "error", err)
		return nil, err
	}

	// Remove '0x' prefix if present
	rawTxHex = strings.TrimPrefix(rawTxHex, "0x")

	// Retrieve the private key
	entry, err := req.Storage.Get(ctx, "keys/"+keyName)
	if err != nil {
		b.logger.Error("Error retrieving key", "error", err)
		return nil, sanitizeError(err, "failed to retrieve key")
	}
	if entry == nil {
		return nil, errors.New("key not found")
	}

	// Validate stored private key before use
	if err := validatePrivateKey(entry.Value); err != nil {
		b.logger.Error("Stored private key validation failed", "error", err)
		return nil, sanitizeError(err, "invalid stored key")
	}

	privateKeyECDSA, err := crypto.ToECDSA(entry.Value)
	if err != nil {
		b.logger.Error("Error parsing private key", "error", err)
		return nil, sanitizeError(err, "failed to parse key")
	}

	// Decode the raw transaction
	rawTxBytes, err := hex.DecodeString(rawTxHex)
	if err != nil {
		b.logger.Error("Failed to decode raw transaction hex", "error", err)
		return nil, fmt.Errorf("error decoding raw transaction hex: %w", err)
	}

	// Parse the raw transaction into a types.Transaction object
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(rawTxBytes); err != nil {
		b.logger.Error("Failed to unmarshal raw transaction", "error", err)
		return nil, fmt.Errorf("error unmarshalling transaction: %w", err)
	}

	// Validate transaction structure
	if err := b.validateTransaction(tx); err != nil {
		b.logger.Error("Transaction validation failed", "error", err)
		return nil, err
	}

	// Use London signer (EIP-1559) or Legacy signer based on transaction type
	// This is more secure than the deprecated HomesteadSigner
	var signer types.Signer
	chainID := tx.ChainId()
	if chainID == nil {
		// For legacy transactions without chain ID, use homestead signer
		// but this should be discouraged in production
		signer = types.HomesteadSigner{}
		b.logger.Warn("Using HomesteadSigner for transaction without chain ID - consider using EIP-155")
	} else {
		// Use the appropriate signer based on the transaction type
		if tx.Type() == types.DynamicFeeTxType {
			signer = types.NewLondonSigner(chainID)
		} else {
			signer = types.NewEIP155Signer(chainID)
		}
	}

	signedTx, err := types.SignTx(tx, signer, privateKeyECDSA)
	if err != nil {
		b.logger.Error("Failed to sign transaction", "error", err)
		return nil, sanitizeError(err, "transaction signing failed")
	}

	// Serialize the signed transaction
	signedTxBytes, err := signedTx.MarshalBinary()
	if err != nil {
		b.logger.Error("Failed to marshal signed transaction", "error", err)
		return nil, sanitizeError(err, "failed to encode signed transaction")
	}

	b.logger.Info("Transaction signed successfully", 
		"type", signedTx.Type(),
		"hash", signedTx.Hash().Hex(),
		"chainId", signedTx.ChainId())

	// Return the signed transaction
	return &logical.Response{
		Data: map[string]interface{}{
			"signed_transaction": "0x" + hex.EncodeToString(signedTxBytes),
			"transaction_hash":   signedTx.Hash().Hex(),
		},
	}, nil
}

// validateTransaction performs basic security validation on the transaction
func (b *backend) validateTransaction(tx *types.Transaction) error {
	// Check for reasonable gas limits to prevent potential DoS
	if tx.Gas() > 50000000 { // 50M gas limit
		return errors.New("gas limit too high")
	}

	// Check for reasonable gas price (prevent extremely high fees)
	if tx.GasPrice() != nil && tx.GasPrice().Cmp(big.NewInt(1000000000000000)) > 0 { // 1000 Gwei
		return errors.New("gas price too high")
	}

	// Check for reasonable gas tip cap and fee cap for EIP-1559 transactions
	if tx.Type() == types.DynamicFeeTxType {
		if tx.GasTipCap() != nil && tx.GasTipCap().Cmp(big.NewInt(100000000000)) > 0 { // 100 Gwei
			return errors.New("gas tip cap too high")
		}
		if tx.GasFeeCap() != nil && tx.GasFeeCap().Cmp(big.NewInt(1000000000000)) > 0 { // 1000 Gwei
			return errors.New("gas fee cap too high")
		}
	}

	// Validate value is not negative (should not happen with *big.Int but safety check)
	if tx.Value() != nil && tx.Value().Sign() < 0 {
		return errors.New("transaction value cannot be negative")
	}

	// Check for reasonable transaction value (prevent accidental large transfers)
	maxValue := new(big.Int).Mul(big.NewInt(1000), big.NewInt(1e18)) // 1000 ETH
	if tx.Value() != nil && tx.Value().Cmp(maxValue) > 0 {
		b.logger.Warn("Large transaction value detected", "value", tx.Value().String())
		// Don't reject, just warn, as this might be legitimate
	}

	// Basic nonce validation
	if tx.Nonce() > 1000000 { // Reasonable nonce limit
		return errors.New("nonce too high")
	}

	return nil
}

func main() {
	apiClientMeta := &api.PluginAPIClientMeta{}
	flags := apiClientMeta.FlagSet()
	flags.Parse(os.Args[1:])

	tlsConfig := apiClientMeta.GetTLSConfig()
	tlsProviderFunc := api.VaultPluginTLSProvider(tlsConfig)

	err := plugin.Serve(&plugin.ServeOpts{
		BackendFactoryFunc: Factory,
		TLSProviderFunc:    tlsProviderFunc,
	})
	if err != nil {
		logger := hclog.New(&hclog.LoggerOptions{})
		logger.Error("plugin shutting down", "error", err)
		os.Exit(1)
	}
}
