package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncarlier/secevent-cli/internal/token"
)

var decodeCmd = &cobra.Command{
	Use:   "decode [token]",
	Short: "Decode and display a Security Event Token",
	Long: `Decode and display the contents of a JWT-encoded Security Event Token.
The token can be provided as an argument or via STDIN. Stream processing is supported via STDIN.`,
	Example: `  secevent decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  echo "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." | secevent decode
  cat tokens.txt | secevent decode`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			tokenString := args[0]
			if tokenString == "" {
				fmt.Fprintf(os.Stderr, "Error: token is required\n")
				os.Exit(token.ExitInvalidArgs)
			}

			result, err := token.Decode(tokenString)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error decoding token: %v\n", err)
				os.Exit(token.ExitInvalidToken)
			}

			output, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error formatting output: %v\n", err)
				os.Exit(token.ExitGeneralError)
			}

			fmt.Println(string(output))
			return nil
		}

		// Read from STDIN
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			tokenString := strings.TrimSpace(scanner.Text())
			if tokenString == "" {
				continue
			}

			result, err := token.Decode(tokenString)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error decoding token: %v\n", err)
				os.Exit(token.ExitInvalidToken)
			}

			output, err := json.Marshal(result) // Compact JSON for stream
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error formatting output: %v\n", err)
				os.Exit(token.ExitGeneralError)
			}

			fmt.Println(string(output))
		}

		if err := scanner.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "Error reading from STDIN: %v\n", err)
			os.Exit(token.ExitGeneralError)
		}

		return nil
	},
}
