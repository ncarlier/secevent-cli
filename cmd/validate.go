package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/ncarlier/secevent-cli/internal/token"
)

var (
	validateKeyFile  string
	validateIssuer   string
	validateAudience string
)

var validateCmd = &cobra.Command{
	Use:   "validate [token]",
	Short: "Validate a Security Event Token",
	Long: `Verify the signature and validate the structure of a Security Event Token.
The token can be provided as an argument or via STDIN. Stream processing is supported via STDIN.`,
	Example: `  secevent validate -k public-key.pem -i https://issuer.example.com eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  echo "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." | secevent validate -k public-key.pem
  cat tokens.txt | secevent validate -k public-key.pem`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if validateKeyFile == "" {
			fmt.Fprintf(os.Stderr, "Error: public key file is required (use --key or -k)\n")
			os.Exit(token.ExitInvalidArgs)
		}

		// Check if key file exists
		if _, err := os.Stat(validateKeyFile); os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Error: key file not found: %s\n", validateKeyFile)
			os.Exit(token.ExitFileNotFound)
		}

		keyData, err := os.ReadFile(validateKeyFile) // #nosec G304
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: failed to read public key: %v\n", err)
			os.Exit(token.ExitGeneralError)
		}

		publicKey, err := token.ParsePublicKey(keyData)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: key format error: %v\n", err)
			os.Exit(token.ExitKeyFormatError)
		}

		if len(args) > 0 {
			tokenString := args[0]
			if tokenString == "" {
				fmt.Fprintf(os.Stderr, "Error: token is required\n")
				os.Exit(token.ExitInvalidArgs)
			}

			opts := token.ValidateOptions{
				ExpectedIssuer:   validateIssuer,
				ExpectedAudience: validateAudience,
			}
			err := token.ValidateWithKey(tokenString, publicKey, opts)
			if err != nil {
				if strings.Contains(err.Error(), "signature") {
					fmt.Fprintf(os.Stderr, "Error: signature verification failed: %v\n", err)
					os.Exit(token.ExitSignatureFailed)
				} else {
					fmt.Fprintf(os.Stderr, "Error: token validation failed: %v\n", err)
					os.Exit(token.ExitValidationFailed)
				}
			}
			fmt.Println("Token is valid")
			return nil
		}

		// Read from STDIN
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			tokenString := strings.TrimSpace(scanner.Text())
			if tokenString == "" {
				continue
			}

			opts := token.ValidateOptions{
				ExpectedIssuer:   validateIssuer,
				ExpectedAudience: validateAudience,
			}
			err := token.ValidateWithKey(tokenString, publicKey, opts)
			if err != nil {
				if strings.Contains(err.Error(), "signature") {
					fmt.Fprintf(os.Stderr, "Error: signature verification failed: %v\n", err)
					os.Exit(token.ExitSignatureFailed)
				} else {
					fmt.Fprintf(os.Stderr, "Error: token validation failed: %v\n", err)
					os.Exit(token.ExitValidationFailed)
				}
			}
			fmt.Println("Token is valid")
		}

		if err := scanner.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "Error reading from STDIN: %v\n", err)
			os.Exit(token.ExitGeneralError)
		}

		return nil
	},
}

func init() {
	validateCmd.Flags().StringVarP(&validateKeyFile, "key", "k", "", "Path to public key file (PEM format)")
	validateCmd.Flags().StringVarP(&validateIssuer, "issuer", "i", "", "Expected issuer")
	validateCmd.Flags().StringVarP(&validateAudience, "audience", "a", "", "Expected audience")
}
