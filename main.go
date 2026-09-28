package main

import (
	"os"

	"github.com/ncarlier/secevent-cli/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
