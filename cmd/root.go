package cmd

import (
	"github.com/spf13/cobra"

	"github.com/ncarlier/secevent-cli/internal/version"
)

var rootCmd = &cobra.Command{
	Use:     "secevent",
	Version: version.Version,
	Short:   "A POSIX-compliant command-line interface for managing Security Event Tokens (SET)",
	Long: `secevent provides tools to encode, decode, and validate JWT-encoded 
Security Event Tokens as defined in RFC 8417. It supports signing tokens with 
private keys and verifying token signatures.`,
}

// Execute runs the root command
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.AddCommand(decodeCmd)
	rootCmd.AddCommand(validateCmd)
	rootCmd.AddCommand(encodeCmd)
}
