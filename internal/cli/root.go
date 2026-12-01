package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/lamb-systems/dottie/internal/platform"
)

const help = `Dottie — directory-first preference sync for Linux and GNOME, through your Atmosphere account

Usage:
  dottie help
  dottie version
  dottie targets list
  dottie targets add [--source SOURCE] [--id ID] [--mode MODE] [--exclude PATTERN]... (PATH | --preset PRESET)
  dottie targets add --source gnome --id ID [--mode MODE] (--preset PRESET | --category CATEGORY)...
  dottie targets remove <id>
  dottie targets mode <id> <auto-apply|review|backup-only>
  dottie targets approve --id ID (--preset PRESET | --category CATEGORY)...
  dottie targets categories
  dottie plan --from FILE [--json]
  dottie status
  dottie position status [--did DID | --handle HANDLE] [--vault HEX]
  dottie push [--did DID | --handle HANDLE] [--vault HEX] [--device-id ID] [--confirm HEX | --non-interactive]
  dottie pull [--did DID | --handle HANDLE] [--vault HEX] [--settings ID=(CATEGORY[,CATEGORY] | @PRESET)]... [--confirm HEX | --non-interactive]
  dottie sync [--did DID | --handle HANDLE] [--vault HEX] [--confirm HEX]
  dottie account login --handle HANDLE [--no-browser] [--timeout DURATION]
  dottie account default [--did DID | --handle HANDLE | --clear]
  dottie account status [--did DID | --handle HANDLE] [--refresh]
  dottie account logout [--did DID | --handle HANDLE] [--remote]
  dottie account bootstrap --vault-name NAME --device-id ID [--did DID | --handle HANDLE]
`

func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return printOutput(stdout, stderr, help)
	}
	if args[0] == "targets" {
		return runTargets(args[1:], stdout, stderr, os.Getenv)
	}
	if args[0] == "position" {
		return runPosition(
			args[1:],
			stdout,
			stderr,
			os.Getenv,
			func() (accountKeyring, error) { return platform.NewKeyring() },
		)
	}
	switch args[0] {
	case "status":
		return runManual(args, stdout, stderr, os.Getenv)
	case "pull":
		return runPull(args, stdout, stderr, func() (accountKeyring, error) { return platform.NewKeyring() }, os.Getenv)
	case "push":
		return runPush(args, stdout, stderr, func() (accountKeyring, error) { return platform.NewKeyring() }, os.Getenv)
	case "sync":
		return runSync(args, stdout, stderr, func() (accountKeyring, error) { return platform.NewKeyring() }, os.Getenv)
	}
	if args[0] == "plan" {
		return runPlan(args[1:], stdout, stderr)
	}
	if args[0] == "account" {
		return runAccount(args[1:], stdout, stderr, func() (accountKeyring, error) {
			return platform.NewKeyring()
		})
	}
	if len(args) != 1 {
		switch args[0] {
		case "help", "--help", "-h", "version", "--version":
			fmt.Fprintln(stderr, "dottie: expected one command; run 'dottie help'")
		default:
			fmt.Fprintf(stderr, "dottie: unsupported command %q; run 'dottie help'\n", args[0])
		}
		return 2
	}

	switch args[0] {
	case "help", "--help", "-h":
		return printOutput(stdout, stderr, help)
	case "version", "--version":
		return printOutput(stdout, stderr, "dottie dev (scaffold)\n")
	default:
		fmt.Fprintf(stderr, "dottie: unsupported command %q; run 'dottie help'\n", args[0])
		return 2
	}
}

func printOutput(stdout, stderr io.Writer, text string) int {
	if _, err := io.WriteString(stdout, text); err != nil {
		fmt.Fprintln(stderr, "dottie: cannot write command output")
		return 1
	}
	return 0
}
