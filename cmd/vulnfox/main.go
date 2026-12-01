// Command vulnfox is the VulnFox CLI.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/vulnfox-ai/cli/internal/cli"
)

func main() {
	env := cli.OSEnv()
	if err := cli.NewRoot(env).Execute(); err != nil {
		code := 2
		var e *cli.ExitError
		if errors.As(err, &e) {
			code = e.Code
		}
		fmt.Fprintln(os.Stderr, "vulnfox:", err)
		os.Exit(code)
	}
}
