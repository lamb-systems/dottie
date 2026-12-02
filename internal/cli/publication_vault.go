package cli

import (
	"context"
	"errors"
	"fmt"
	"os"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
)

const (
	pullVaultFromBinding        = "binding"
	pullVaultFromProvider       = "provider"
	pullVaultFromAlias          = "alias"
	pullVaultFromPublishedAlias = "published-alias"
)

type vaultSelector struct {
	Fingerprint [32]byte
	Alias       string
}

func parseVaultSelector(value string) (vaultSelector, error) {
	fingerprint, err := parseVaultFingerprint(value)
	if err == nil && fingerprint != ([32]byte{}) {
		return vaultSelector{Fingerprint: fingerprint}, nil
	}
	if err := publication.ValidateAlias(value); err != nil {
		return vaultSelector{}, errors.New(
			"--vault must be a 32-byte hexadecimal identifier or a lowercase alias",
		)
	}
	return vaultSelector{Alias: value}, nil
}

type pullVaultFactory func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error)

type vaultSelectionSource interface {
	ResolveSelection(context.Context, service.VaultSelection) (service.VaultSelection, error)
}

type resolvedVault struct {
	Vault     [32]byte
	Origin    string
	Directory string
	Alias     string
}

var (
	errNoLocalVault        = errors.New("no local publication vault is recorded")
	errAmbiguousLocalVault = errors.New("the local publication state holds several vaults; pass --vault")
)

type publicationStateLayout struct {
	paths       platform.Paths
	directories []publicationstate.BindingDirectory
}

func readPublicationStateLayout(paths platform.Paths) (publicationStateLayout, error) {
	directories, err := publicationstate.ReadBindingDirectories(paths.PublicationStateDir())
	if err != nil {
		return publicationStateLayout{}, err
	}
	return publicationStateLayout{paths: paths, directories: directories}, nil
}

func (layout publicationStateLayout) directoryFor(vault [32]byte) string {
	for _, entry := range layout.directories {
		if entry.Binding.Vault == vault {
			return entry.Directory
		}
	}
	return layout.paths.PublicationStateDir()
}

func publicationStateDirectoryFor(paths platform.Paths, vault [32]byte) string {
	directory := paths.PublicationStateDirFor(vault)
	if info, err := os.Lstat(directory); err == nil && info.IsDir() {
		return directory
	}
	return paths.PublicationStateDir()
}

func (layout publicationStateLayout) single() (publicationstate.BindingDirectory, error) {
	switch len(layout.directories) {
	case 0:
		return publicationstate.BindingDirectory{}, errNoLocalVault
	case 1:
		return layout.directories[0], nil
	default:
		return publicationstate.BindingDirectory{}, errAmbiguousLocalVault
	}
}

func requestedVaultSelection(command *urfave.Command) (service.VaultSelection, error) {
	selection := service.VaultSelection{DeviceID: command.String("device-id")}
	if !command.IsSet("vault") {
		return selection, nil
	}
	selector, err := parseVaultSelector(command.String("vault"))
	if err != nil {
		return service.VaultSelection{}, err
	}
	selection.Vault = selector.Fingerprint
	selection.Alias = selector.Alias
	return selection, nil
}

func resolvePublicationSelection(
	ctx context.Context,
	selections vaultSelectionSource,
	requested service.VaultSelection,
	directory, accountDID string,
) (resolvedVault, error) {
	requested.AccountDID = accountDID
	selected, err := selections.ResolveSelection(ctx, requested)
	if err == nil {
		return resolvedVault{Vault: selected.Vault, Alias: selected.Alias, Origin: pullVaultOrigin(requested)}, nil
	}
	if !errors.Is(err, service.ErrNoVaultSelection) && !errors.Is(err, service.ErrAmbiguousVaultSelection) {
		return resolvedVault{}, err
	}
	stored, bindingErr := publicationstate.ReadBinding(directory)
	if bindingErr != nil || stored.Vault == ([32]byte{}) || stored.AccountDID != accountDID {
		return resolvedVault{}, err
	}
	return resolvedVault{Vault: stored.Vault, Origin: pullVaultFromBinding}, nil
}

func resolvePublicationVault(
	ctx context.Context,
	command *urfave.Command,
	label string,
	vaults pullVaultFactory,
	session pushSession,
	selector vaultSelector,
	paths platform.Paths,
) (resolvedVault, error) {
	if selector.Fingerprint != ([32]byte{}) {
		return resolvedVault{
			Vault:     selector.Fingerprint,
			Directory: publicationStateDirectoryFor(paths, selector.Fingerprint),
		}, nil
	}
	if selector.Alias != "" {
		return resolvePublishedAliasVault(ctx, command, label, vaults, session, selector, paths)
	}
	layout, err := readPublicationStateLayout(paths)
	if err != nil {
		return resolvedVault{}, unreadablePositionExit(command, label, pullStoreReason(err))
	}
	stored, err := layout.single()
	switch {
	case err == nil:
		return resolvedVault{
			Vault: stored.Binding.Vault, Origin: pullVaultFromBinding, Directory: stored.Directory,
		}, nil
	case !errors.Is(err, errNoLocalVault):
		return resolvedVault{}, urfave.Exit(label+" refused: "+err.Error()+"; nothing was changed", 3)
	}
	published, err := vaults(ctx, command, session)
	if err != nil {
		return resolvedVault{}, publishedVaultFailure(command, label, err)
	}
	if published.Registry.Status == service.RegistryUnavailable {
		if err := writeRegistryUnavailable(command, label); err != nil {
			return resolvedVault{}, err
		}
	}
	return resolvedVault{
		Vault: published.Vault, Origin: pullVaultFromProvider, Directory: paths.PublicationStateDir(),
	}, nil
}

func resolvePublishedAliasVault(
	ctx context.Context,
	command *urfave.Command,
	label string,
	vaults pullVaultFactory,
	session pushSession,
	selector vaultSelector,
	paths platform.Paths,
) (resolvedVault, error) {
	vault, err := resolveLocalVaultAlias(ctx, selector.Alias, session.Session.DID, paths)
	switch {
	case err == nil:
		return resolvedVault{
			Vault:     vault,
			Origin:    pullVaultFromAlias,
			Alias:     selector.Alias,
			Directory: publicationStateDirectoryFor(paths, vault),
		}, nil
	case errors.Is(err, service.ErrAmbiguousVaultSelection):
		return resolvedVault{}, urfave.Exit(
			label+" refused: the alias "+escapeField(selector.Alias)+
				" names more than one local vault; pass the 32-byte fingerprint instead; nothing was changed",
			3,
		)
	case errors.Is(err, state.ErrStateLocked):
		return resolvedVault{}, urfave.Exit(
			label+" refused: the local state store is in use by another dottie run, so the alias "+
				escapeField(selector.Alias)+" cannot be resolved; pass the 32-byte fingerprint or retry when "+
				"that run finishes; nothing was changed",
			3,
		)
	case !errors.Is(err, service.ErrNoVaultSelection):
		return resolvedVault{}, urfave.Exit(
			label+" refused: the local vault alias could not be resolved; nothing was changed",
			3,
		)
	}
	published, err := vaults(ctx, command, session)
	if err != nil {
		return resolvedVault{}, publishedVaultFailure(command, label, err)
	}
	finding := pullFinding{Kind: pullFindingUnreadable, Reason: pullReasonHead}
	if published.Registry.Status != service.RegistryVerified {
		if err := writeCommandOutput(command, renderPullFinding(finding)); err != nil {
			return resolvedVault{}, err
		}
		return resolvedVault{}, urfave.Exit(
			label+" refused: no local vault records the alias "+escapeField(selector.Alias)+
				", and the published registry is unavailable; sign in again to grant "+publication.RegistryNSID+
				", or pass the 32-byte fingerprint; nothing was changed",
			3,
		)
	}
	for _, entry := range published.Registry.Vaults {
		if entry.Alias != selector.Alias {
			continue
		}
		return resolvedVault{
			Vault:     entry.Vault,
			Origin:    pullVaultFromPublishedAlias,
			Alias:     selector.Alias,
			Directory: paths.PublicationStateDir(),
		}, nil
	}
	if err := writeCommandOutput(command, renderPullFinding(finding)); err != nil {
		return resolvedVault{}, err
	}
	return resolvedVault{}, urfave.Exit(
		label+" refused: no local vault and no published registry entry carries the alias "+
			escapeField(selector.Alias)+"; pass the 32-byte fingerprint; nothing was changed",
		3,
	)
}

func resolveLocalVaultAlias(
	ctx context.Context,
	alias, accountDID string,
	paths platform.Paths,
) ([32]byte, error) {
	store, err := state.Open(paths)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = store.Close() }()
	coordinator, err := service.NewCoordinator(service.Dependencies{State: store, Paths: paths})
	if err != nil {
		return [32]byte{}, err
	}
	selected, err := coordinator.ResolveSelection(ctx, service.VaultSelection{
		Alias: alias, AccountDID: accountDID,
	})
	if err != nil {
		return [32]byte{}, err
	}
	return selected.Vault, nil
}

func publicationPositionAbsent(err error) bool {
	var storeError *publicationstate.Error
	return errors.As(err, &storeError) && storeError.Reason() == publicationstate.ReasonPositionAbsent
}

func pullVaultOrigin(requested service.VaultSelection) string {
	if requested.Alias != "" {
		return pullVaultFromAlias
	}
	return ""
}

func renderResolvedVault(vault resolvedVault) string {
	switch vault.Origin {
	case pullVaultFromBinding:
		return fmt.Sprintf("vault: %x (resolved from the recorded binding)\n", vault.Vault)
	case pullVaultFromProvider:
		return fmt.Sprintf("vault: %x (adopted from the published position at self)\n", vault.Vault)
	case pullVaultFromAlias:
		return fmt.Sprintf(
			"vault: %x (resolved from the local alias %s)\n",
			vault.Vault,
			escapeField(vault.Alias),
		)
	case pullVaultFromPublishedAlias:
		return fmt.Sprintf(
			"vault: %x (resolved from the published alias %s)\n",
			vault.Vault,
			escapeField(vault.Alias),
		)
	}
	return ""
}

func writeResolvedVault(command *urfave.Command, vault resolvedVault) error {
	output := renderResolvedVault(vault)
	if output == "" {
		return nil
	}
	return writeCommandOutput(command, output)
}

func unreadablePositionExit(command *urfave.Command, label, reason string) error {
	if err := writeCommandOutput(
		command,
		renderPullFinding(pullFinding{Kind: pullFindingUnreadable, Reason: reason}),
	); err != nil {
		return err
	}
	return urfave.Exit(label+" refused: the local position store cannot be inspected read-only; nothing was changed", 3)
}

func publishedVaultFailure(command *urfave.Command, label string, err error) error {
	if errors.Is(err, service.ErrPublicationHeadAbsent) {
		if writeErr := writeCommandOutput(
			command,
			renderPullFinding(pullFinding{Kind: pullFindingNoPublication}),
		); writeErr != nil {
			return writeErr
		}
		return urfave.Exit(
			label+" refused: the account publishes no v2 position record at self, so there is no vault to adopt; pass --vault to name the vault this command acts on; nothing was changed",
			3,
		)
	}
	finding := pullFinding{Kind: pullFindingUnreadable, Reason: pullReasonHead}
	var reasoned pullViewReasoner
	if errors.As(err, &reasoned) {
		finding.Reason = reasoned.Reason()
	}
	if writeErr := writeCommandOutput(command, renderPullFinding(finding)); writeErr != nil {
		return writeErr
	}
	if errors.Is(err, atproto.ErrAmbiguousTransport) || errors.Is(err, atproto.ErrRevisionMoving) {
		return urfave.Exit(label+" is indeterminate: the published vault read did not resolve; re-run dottie "+label, 4)
	}
	if errors.Is(err, service.ErrPublicationHeadIdentity) || errors.Is(err, service.ErrPublicationHeadInput) {
		return urfave.Exit(
			label+" refused: the account identity does not match the authorized session; nothing was changed",
			3,
		)
	}
	return urfave.Exit(label+" refused: the published vault cannot be read or validated; nothing was changed", 3)
}

func productionPullVaultFactory(openKeyring accountKeyringFactory, env func(string) string) pullVaultFactory {
	return func(
		ctx context.Context,
		_ *urfave.Command,
		session pushSession,
	) (service.PublishedVault, error) {
		identity, _, reader, closeResources, err := openAuthorizedPublicationReader(ctx, openKeyring, env, session)
		if err != nil {
			return service.PublishedVault{}, err
		}
		defer closeResources()
		return service.ResolvePublishedVault(ctx, service.PublicationRegistryConfig{
			DID: identity.DID, Session: session.Session, Reader: reader,
		})
	}
}

func writeRegistryUnavailable(command *urfave.Command, label string) error {
	_, err := fmt.Fprintf(
		command.ErrWriter,
		"%s: the published vault registry is unavailable: this session holds no grant for %s, so only the vault at self is discovered; sign in again to add it\n",
		label,
		publication.RegistryNSID,
	)
	return err
}
