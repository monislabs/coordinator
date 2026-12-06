package main

import (
	"os"
	"path/filepath"

	"github.com/monislabs/coordinator/internal/cli"
)

var (
	version = "1.0.0"
	commit  = "dev"
)

func main() {
	cli.Version = version
	cli.Commit = commit
	os.Exit(cli.Run(filepath.Base(os.Args[0]), os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}
