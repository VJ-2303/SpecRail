// Command rail is the blocking Linux hybrid coding harness CLI.
package main

import (
	"os"

	"rail/internal/cli"
	"rail/internal/sandbox"
)

func main() {
	// Must execute before any goroutines are spawned so Landlock fallback runs
	// in a clean single-threaded child before execve'ing the sandboxed command.
	if handled, code := sandbox.MaybeRunLandlockChild(); handled {
		os.Exit(code)
	}
	os.Exit(cli.Execute(os.Args[1:]))
}
