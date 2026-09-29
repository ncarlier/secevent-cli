package cmd

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncarlier/secevent-cli/internal/token"
)

var (
	encodePayloadFile string
	encodeKeyFile     string
	encodeKeyFormat   string
	encodeKeyPassword string
	encodeKeyAlias    string
	encodeAlgorithm   string
	encodeKeyID       string
	encodeIssuer      string
	encodeAudience    string
	encodeSubject     string
	encodeTxn         string
)

var encodeCmd = &cobra.Command{
	Use:   "encode",
	Short: "Encode and sign a Security Event Token",
	Long: `Create a new Security Event Token from a JSON event payload.
The payload can be provided via a file or STDIN. Stream processing (JSON Lines) is supported.`,
	Example: `  secevent encode -p event.json -k private-key.pem -alg RS256 -i https://issuer.example.com
  secevent encode -p event.json -k cert.p12 --key-format p12 --key-password secret --key-alias mykey -alg RS256 -i https://issuer.example.com
  cat events.jsonl | secevent encode -k private-key.pem -alg RS256 -i https://issuer.example.com`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if encodeKeyFile == "" {
			fmt.Fprintf(os.Stderr, "Error: private key file is required (use --key or -k)\n")
			os.Exit(token.ExitInvalidArgs)
		}

		if encodeAlgorithm == "" {
			encodeAlgorithm = "RS512"
		}

		// Check if key file exists
		if _, err := os.Stat(encodeKeyFile); os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Error: key file not found: %s\n", encodeKeyFile)
			os.Exit(token.ExitFileNotFound)
		}

		var privateKey interface{}
		var err error

		switch encodeKeyFormat {
		case "pem":
			privateKey, err = extractPrivateKeyFromPEM(encodeKeyFile, encodeKeyPassword)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				os.Exit(token.ExitKeyFormatError)
			}
		case "p12", "pkcs12":
			privateKey, err = extractPrivateKeyFromP12(encodeKeyFile, encodeKeyPassword, encodeKeyAlias)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				os.Exit(token.ExitKeyFormatError)
			}
		default:
			fmt.Fprintf(os.Stderr, "Error: unsupported key format: %s. Supported formats: pem, p12\n", encodeKeyFormat)
			os.Exit(token.ExitInvalidArgs)
		}

		var reader io.Reader = os.Stdin
		payloadPath := encodePayloadFile

		if payloadPath != "" && payloadPath != "-" {
			// Check if payload file exists
			if _, err := os.Stat(payloadPath); os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "Error: payload file not found: %s\n", payloadPath)
				os.Exit(token.ExitFileNotFound)
			}

			file, err := os.Open(payloadPath) // #nosec G304
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: failed to open payload file: %v\n", err)
				os.Exit(token.ExitGeneralError)
			}
			defer file.Close()
			reader = file
		}

		decoder := json.NewDecoder(reader)
		for {
			var events map[string]interface{}
			err := decoder.Decode(&events)
			if err == io.EOF {
				break
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: failed to parse payload JSON: %v\n", err)
				os.Exit(token.ExitGeneralError)
			}

			opts := token.EncodeOptions{
				Algorithm: encodeAlgorithm,
				KeyID:     encodeKeyID,
				Issuer:    encodeIssuer,
				Audience:  encodeAudience,
				Subject:   encodeSubject,
				Txn:       encodeTxn,
			}
			tokenString, err := token.EncodeWithKey(events, privateKey, &opts)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error encoding token: %v\n", err)
				os.Exit(token.ExitGeneralError)
			}

			fmt.Println(tokenString)
		}

		return nil
	},
}

func init() {
	encodeCmd.Flags().StringVarP(&encodePayloadFile, "payload", "p", "", "Path to JSON file containing the event payload")
	encodeCmd.Flags().StringVarP(&encodeKeyFile, "key", "k", "", "Path to private key file")
	encodeCmd.Flags().StringVarP(&encodeKeyFormat, "key-format", "", "pem", "Format of the key file (pem, p12)")
	encodeCmd.Flags().StringVarP(&encodeKeyPassword, "key-password", "", "", "Password for decrypting the key (if required)")
	encodeCmd.Flags().StringVarP(&encodeKeyAlias, "key-alias", "", "", "Alias of the private key to use (required if p12 contains multiple keys)")
	encodeCmd.Flags().StringVarP(&encodeAlgorithm, "algorithm", "", "RS512", "Signing algorithm (RS256, RS384, RS512, ES256, ES384, ES512)")
	encodeCmd.Flags().StringVarP(&encodeKeyID, "key-id", "", "", "Key ID for the JWT header")
	encodeCmd.Flags().StringVarP(&encodeIssuer, "issuer", "i", "", "Token issuer")
	encodeCmd.Flags().StringVarP(&encodeAudience, "audience", "a", "", "Token audience")
	encodeCmd.Flags().StringVarP(&encodeSubject, "subject", "s", "", "Token subject")
	encodeCmd.Flags().StringVarP(&encodeTxn, "txn", "t", "", "Token transaction ID")
}

func extractPrivateKeyFromP12(p12Path, password, alias string) (interface{}, error) {
	// check if openssl is installed
	if _, err := exec.LookPath("openssl"); err != nil {
		return nil, fmt.Errorf("openssl is required to parse p12 files: %w", err)
	}

	// #nosec G204
	cmd := exec.Command("openssl", "pkcs12", "-in", p12Path, "-nodes", "-passin", "stdin")
	cmd.Stdin = strings.NewReader(password + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("failed to decode P12 file (openssl error): %v - %s", err, string(out))
	}

	lines := strings.Split(string(out), "\n")

	type keyEntry struct {
		alias    string
		pemBlock []byte
	}

	var entries []keyEntry
	var currentAlias string
	var inKey bool
	var currentKey bytes.Buffer

	for _, line := range lines {
		if strings.HasPrefix(line, "    friendlyName: ") {
			currentAlias = strings.TrimSpace(strings.TrimPrefix(line, "    friendlyName: "))
		}
		if strings.HasPrefix(line, "-----BEGIN ") && strings.Contains(line, "PRIVATE KEY-----") {
			inKey = true
		}
		if inKey {
			currentKey.WriteString(line + "\n")
			if strings.HasPrefix(line, "-----END ") && strings.Contains(line, "PRIVATE KEY-----") {
				inKey = false
				entries = append(entries, keyEntry{alias: currentAlias, pemBlock: currentKey.Bytes()})
				currentAlias = ""
				currentKey.Reset()
			}
		}
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("P12 file contains no private key")
	}

	var selectedBlock []byte
	if alias != "" {
		for _, e := range entries {
			if e.alias == alias {
				selectedBlock = e.pemBlock
				break
			}
		}
		if selectedBlock == nil {
			return nil, fmt.Errorf("P12 file contains no private key with alias '%s'", alias)
		}
	} else {
		if len(entries) > 1 {
			return nil, fmt.Errorf("P12 file contains multiple private keys. Please specify one using --key-alias")
		}
		selectedBlock = entries[0].pemBlock
	}

	return token.ParsePrivateKey(selectedBlock)
}

func extractPrivateKeyFromPEM(pemPath, password string) (interface{}, error) {
	keyData, err := os.ReadFile(pemPath) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("failed to read private key: %w", err)
	}

	block, _ := pem.Decode(keyData)
	isEncrypted := false
	if block != nil {
		if block.Type == "ENCRYPTED PRIVATE KEY" {
			isEncrypted = true
		} else if strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
			isEncrypted = true
		}
	}

	if isEncrypted {
		if password == "" {
			return nil, fmt.Errorf("private key is encrypted. Please provide a password using --key-password")
		}

		// check if openssl is installed
		if _, err := exec.LookPath("openssl"); err != nil {
			return nil, fmt.Errorf("openssl is required to decrypt PEM files: %w", err)
		}

		// #nosec G204
		cmd := exec.Command("openssl", "pkey", "-in", pemPath, "-passin", "stdin")
		cmd.Stdin = strings.NewReader(password + "\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt PEM file (openssl error): %v - %s", err, string(out))
		}
		keyData = out
	}

	privateKey, err := token.ParsePrivateKey(keyData)
	if err != nil {
		return nil, fmt.Errorf("key format error (PEM expected): %w", err)
	}

	return privateKey, nil
}
