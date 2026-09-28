package cmd

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"software.sslmate.com/src/go-pkcs12"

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

		keyData, err := os.ReadFile(encodeKeyFile) // #nosec G304
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: failed to read private key: %v\n", err)
			os.Exit(token.ExitGeneralError)
		}

		var privateKey interface{}

		switch encodeKeyFormat {
		case "pem":
			privateKey, err = token.ParsePrivateKey(keyData)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: key format error (PEM expected): %v\n", err)
				os.Exit(token.ExitKeyFormatError)
			}
		case "p12", "pkcs12":
			//lint:ignore SA1019 ToPEM is deprecated but we need it to extract multiple keys and aliases
			blocks, err := pkcs12.ToPEM(keyData, encodeKeyPassword)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: failed to decode P12 file: %v\n", err)
				os.Exit(token.ExitKeyFormatError)
			}

			var privateKeyBlocks []*pem.Block
			for _, b := range blocks {
				if b.Type == "PRIVATE KEY" {
					privateKeyBlocks = append(privateKeyBlocks, b)
				}
			}

			if len(privateKeyBlocks) == 0 {
				fmt.Fprintf(os.Stderr, "Error: P12 file contains no private key\n")
				os.Exit(token.ExitKeyFormatError)
			}

			var selectedBlock *pem.Block
			if encodeKeyAlias != "" {
				for _, b := range privateKeyBlocks {
					if b.Headers["friendlyName"] == encodeKeyAlias {
						selectedBlock = b
						break
					}
				}
				if selectedBlock == nil {
					fmt.Fprintf(os.Stderr, "Error: P12 file contains no private key with alias '%s'\n", encodeKeyAlias)
					os.Exit(token.ExitKeyFormatError)
				}
			} else {
				if len(privateKeyBlocks) > 1 {
					fmt.Fprintf(os.Stderr, "Error: P12 file contains multiple private keys. Please specify one using --key-alias.\n")
					os.Exit(token.ExitKeyFormatError)
				}
				selectedBlock = privateKeyBlocks[0]
			}

			pemBytes := pem.EncodeToMemory(selectedBlock)
			privateKey, err = token.ParsePrivateKey(pemBytes)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: failed to parse P12 private key: %v\n", err)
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
