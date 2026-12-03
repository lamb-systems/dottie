package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	urfave "github.com/urfave/cli/v3"

	"github.com/bluesky-social/indigo/atproto/syntax"

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
)

func runPosition(
	args []string,
	stdout, stderr io.Writer,
	env func(string) string,
	openKeyring accountKeyringFactory,
) int {
	exitCode := 0
	command := newPositionCommand(stdout, stderr, &exitCode, env, productionAccountDIDSource(openKeyring, env))
	arguments := append([]string{"dottie"}, args...)
	ctx := context.Background()
	if err := command.Run(ctx, arguments); err != nil && exitCode == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return exitCode
}

func newPositionCommand(
	stdout, stderr io.Writer,
	exitCode *int,
	env func(string) string,
	dids accountDIDSource,
) *urfave.Command {
	configure := func(command *urfave.Command) *urfave.Command {
		command.Suggest = false
		command.DefaultCommand = ""
		command.UseShortOptionHandling = false
		command.EnableShellCompletion = false
		command.ReadArgsFromStdin = false
		command.OnUsageError = func(_ context.Context, _ *urfave.Command, err error, _ bool) error {
			return urfave.Exit("usage: "+escapeField(err.Error()), 2)
		}
		return command
	}
	status := configure(&urfave.Command{
		Name:  "status",
		Usage: "inspect local publication positions",
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "did", Usage: "signed-in account DID", OnlyOnce: true},
			&urfave.StringFlag{Name: "handle", Usage: "signed-in account handle", OnlyOnce: true},
			&urfave.StringFlag{
				Name:     "vault",
				Usage:    "vault fingerprint or local alias; defaults to every local publication binding",
				OnlyOnce: true,
			},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			return runPositionStatus(ctx, command, env, dids)
		},
	})
	root := configure(&urfave.Command{
		Name:     "dottie position",
		Usage:    "inspect the local publication position store",
		Commands: []*urfave.Command{status},
		Action: func(context.Context, *urfave.Command) error {
			return usageExit("expected position status")
		},
		Writer:    stdout,
		ErrWriter: stderr,
	})
	root.ExitErrHandler = func(_ context.Context, command *urfave.Command, err error) {
		code := 1
		if exitError, ok := errors.AsType[urfave.ExitCoder](err); ok {
			code = exitError.ExitCode()
		}
		if code != 2 && code != 3 {
			code = 1
		}
		*exitCode = code
		if message := escapeErrorMessage(err.Error()); message != "" {
			fmt.Fprintf(command.ErrWriter, "dottie: %s\n", message)
		}
	}
	return root
}

func runPositionStatus(
	ctx context.Context,
	command *urfave.Command,
	env func(string) string,
	dids accountDIDSource,
) error {
	if command.NArg() != 0 {
		return usageExit("position status takes no positional arguments")
	}
	origin, err := resolveAccountDID(ctx, command, dids)
	if err != nil {
		return accountDIDRefusal("position status", err)
	}
	if err := writeResolvedAccount(command, origin); err != nil {
		return err
	}
	did, err := syntax.ParseDID(command.String("did"))
	if err != nil {
		return usageExit("--did must be a valid account DID")
	}
	selector := vaultSelector{}
	if command.IsSet("vault") {
		selector, err = parseVaultSelector(command.String("vault"))
		if err != nil {
			return usageExit("--vault must be a 32-byte hexadecimal identifier or a lowercase alias")
		}
	}
	paths, err := platform.Resolve(env)
	if err != nil {
		return refused(errors.New("publication state location is unavailable"))
	}
	layout, layoutErr := readPublicationStateLayout(paths)
	if selector.Alias != "" {
		vault, aliasErr := resolveLocalVaultAlias(ctx, selector.Alias, did.String(), paths)
		if aliasErr != nil {
			return positionAliasRefusal(selector.Alias, aliasErr)
		}
		selector.Fingerprint = vault
	}
	if selector.Fingerprint != ([32]byte{}) {
		return inspectPositionVault(ctx, command, paths, layout, layoutErr, did.String(), selector.Fingerprint)
	}
	if layoutErr != nil {
		return refused(layoutErr)
	}
	directories := layout.forAccountAll(did.String())
	switch len(directories) {
	case 0:
		if _, bindingErr := publicationstate.ReadBinding(paths.PublicationStateDir()); bindingErr != nil {
			return refused(bindingErr)
		}
		return refused(errors.New("no local publication position is recorded for this account"))
	case 1:
		inspection, inspectErr := publicationstate.Inspect(ctx, directories[0].Directory, directories[0].Binding)
		if inspectErr != nil {
			return refused(inspectErr)
		}
		return writeCommandOutput(command, renderInspection(inspection))
	default:
		aliases := positionVaultAliases(ctx, paths, did.String())
		var output strings.Builder
		for _, directory := range directories {
			inspection, inspectErr := publicationstate.Inspect(ctx, directory.Directory, directory.Binding)
			if inspectErr != nil {
				return refused(inspectErr)
			}
			output.WriteString(renderVaultInspection(
				directory.Binding.Vault,
				aliases[directory.Binding.Vault],
				inspection,
			))
		}
		return writeCommandOutput(command, output.String())
	}
}

func inspectPositionVault(
	ctx context.Context,
	command *urfave.Command,
	paths platform.Paths,
	layout publicationStateLayout,
	layoutErr error,
	accountDID string,
	vault [32]byte,
) error {
	directory := paths.PublicationStateDir()
	binding := publicationstate.Binding{
		AccountDID: accountDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + accountDID,
		Vault:      vault,
	}
	found := false
	if layoutErr == nil {
		for _, entry := range layout.forAccountAll(accountDID) {
			if entry.Binding.Vault == vault {
				directory = entry.Directory
				binding = entry.Binding
				found = true
				break
			}
		}
	}
	if !found && layoutErr == nil {
		selected, selectionErr := publicationStateDirectory(paths, vault, accountDID)
		if selectionErr == nil {
			directory = selected
		} else if !errors.Is(selectionErr, errPublicationStoreUnsafe) {
			return refused(selectionErr)
		}
	}
	inspection, err := publicationstate.Inspect(ctx, directory, binding)
	if err != nil {
		return refused(err)
	}
	return writeCommandOutput(command, renderInspection(inspection))
}

func positionAliasRefusal(alias string, err error) error {
	switch {
	case errors.Is(err, service.ErrAmbiguousVaultSelection):
		return urfave.Exit(
			"position status refused: the alias "+escapeField(alias)+
				" names more than one local vault; pass the 32-byte fingerprint; nothing was changed",
			3,
		)
	case errors.Is(err, state.ErrStateLocked):
		return urfave.Exit(
			"position status refused: the local state store is in use, so the alias "+
				escapeField(alias)+" cannot be resolved; pass the 32-byte fingerprint or retry; nothing was changed",
			3,
		)
	case errors.Is(err, service.ErrNoVaultSelection):
		return urfave.Exit(
			"position status refused: no local vault records the alias "+escapeField(alias)+
				"; pass the 32-byte fingerprint; nothing was changed",
			3,
		)
	default:
		return refused(err)
	}
}

func positionVaultAliases(
	ctx context.Context,
	paths platform.Paths,
	accountDID string,
) map[[32]byte]string {
	aliases := make(map[[32]byte]string)
	if _, err := os.Lstat(filepath.Join(paths.AppStateDir(), "state.db")); err != nil {
		return aliases
	}
	store, err := state.Open(paths)
	if err != nil {
		return aliases
	}
	defer func() { _ = store.Close() }()
	selections, err := store.VaultSelections(ctx)
	if err != nil {
		return aliases
	}
	for _, selection := range selections {
		if selection.AccountDID == accountDID && selection.Alias != "" {
			aliases[selection.Vault] = selection.Alias
		}
	}
	for _, selection := range selections {
		if selection.AccountDID == "" && selection.Alias != "" {
			if _, exists := aliases[selection.Vault]; !exists {
				aliases[selection.Vault] = selection.Alias
			}
		}
	}
	return aliases
}

func renderVaultInspection(
	vault [32]byte,
	alias string,
	inspection publicationstate.Inspection,
) string {
	prefix := "position: vault=" + hex.EncodeToString(vault[:])
	if alias != "" {
		prefix += " alias=" + escapeField(alias)
	}
	if !inspection.Present {
		return prefix + " empty\n"
	}
	provenance := "first"
	if inspection.Floor.Provenance == publicationstate.ProvenanceReplace {
		provenance = "replace"
	}
	return fmt.Sprintf(
		"%s revision=%d generation=%d provenance=%s sequence=%d\n",
		prefix,
		inspection.Floor.Revision,
		inspection.Floor.Generation,
		provenance,
		inspection.Floor.Sequence,
	)
}

func renderInspection(inspection publicationstate.Inspection) string {
	if !inspection.Present {
		return "position: empty\n"
	}
	provenance := "first"
	if inspection.Floor.Provenance == publicationstate.ProvenanceReplace {
		provenance = "replace"
	}
	return fmt.Sprintf(
		"position: revision=%d generation=%d provenance=%s sequence=%d\n",
		inspection.Floor.Revision,
		inspection.Floor.Generation,
		provenance,
		inspection.Floor.Sequence,
	)
}
