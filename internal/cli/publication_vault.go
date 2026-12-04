package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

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
	KeyLayout publication.KeyLayout
	Bound     bool
	Origin    string
	Directory string
	Alias     string
}

var (
	errNoLocalVault            = errors.New("no local publication vault is recorded")
	errAmbiguousLocalVault     = errors.New("the local publication state holds several vaults; pass --vault")
	errContestedVault          = errors.New("the local publication state for this vault belongs to another account")
	errPublicationStateResidue = errors.New("the local publication state directory holds unresolved state")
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

func publicationStateKeyLayout(
	directory string,
	vault [32]byte,
	accountDID string,
) (publication.KeyLayout, bool, error) {
	binding, err := publicationstate.ReadBinding(directory)
	switch {
	case err == nil:
		if binding.Vault != vault {
			return "", false, errPublicationStoreName
		}
		if accountDID != "" && binding.AccountDID != "" && binding.AccountDID != accountDID {
			return "", false, errContestedVault
		}
		return binding.KeyLayout, true, nil
	case publicationPositionAbsent(err), publicationStateInitialDatabase(err, directory):
		return publication.KeyLayoutOriginal, false, nil
	default:
		return "", false, err
	}
}

func (layout publicationStateLayout) directoryFor(vault [32]byte) string {
	for _, entry := range layout.directories {
		if entry.Binding.Vault == vault {
			return entry.Directory
		}
	}
	return layout.paths.PublicationStateDir()
}

func publicationStateDirectory(paths platform.Paths, vault [32]byte, accountDID string) (string, error) {
	root := paths.PublicationStateDir()
	if err := checkPublicationStoreDirectory(root); err != nil {
		return "", err
	}
	own := paths.PublicationStateDirFor(vault)
	info, err := os.Lstat(own)
	switch {
	case err == nil:
		if err := verifyPublicationStoreDirectory(info); err != nil {
			return "", err
		}
		binding, bindingErr := publicationstate.ReadBinding(own)
		switch {
		case bindingErr == nil:
			return matchingVaultDirectory(own, binding, vault, accountDID)
		case publicationPositionAbsent(bindingErr), publicationStateInitialDatabase(bindingErr, own):
			return emptyPublicationStateDirectory(own)
		default:
			return "", bindingErr
		}
	case !errors.Is(err, os.ErrNotExist):
		return "", errPublicationStoreUnsafe
	}
	binding, bindingErr := publicationstate.ReadBinding(root)
	switch {
	case bindingErr == nil:
		if binding.Vault == vault {
			return matchingVaultDirectory(root, binding, vault, accountDID)
		}
		return own, nil
	case publicationPositionAbsent(bindingErr), publicationStateInitialDatabase(bindingErr, root):
		return emptyPublicationStateDirectory(root)
	default:
		return "", bindingErr
	}
}

func matchingVaultDirectory(
	directory string,
	binding publicationstate.Binding,
	vault [32]byte,
	accountDID string,
) (string, error) {
	if binding.Vault != vault {
		return "", errPublicationStoreName
	}
	if binding.AccountDID != "" && accountDID != "" && binding.AccountDID != accountDID {
		return "", errContestedVault
	}
	return directory, nil
}

func emptyPublicationStateDirectory(directory string) (string, error) {
	residue, err := publicationStateResidue(directory)
	if err != nil {
		return "", err
	}
	if residue {
		return "", fmt.Errorf("%w: %s", errPublicationStateResidue, directory)
	}
	return directory, nil
}

func publicationStateInitialDatabase(err error, directory string) bool {
	var storeError *publicationstate.Error
	if !errors.As(err, &storeError) || storeError.Reason() != publicationstate.ReasonSchema {
		return false
	}
	info, statErr := os.Lstat(filepath.Join(directory, "publication.db"))
	return statErr == nil && info.Mode().IsRegular() && info.Size() == 0
}

func publicationStateResidue(directory string) (bool, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errPublicationStoreUnsafe
	}
	for _, entry := range entries {
		name := entry.Name()
		switch name {
		case "publication.db.lock", "journal.db.lock", "journal.db.apply.lock":
			continue
		case "publication.db", "journal.db":
			info, infoErr := entry.Info()
			if infoErr != nil {
				return false, errPublicationStoreUnsafe
			}
			if info.Mode().IsRegular() && info.Size() == 0 {
				continue
			}
			return true, nil
		case "payloads":
			info, infoErr := entry.Info()
			if infoErr != nil {
				return false, errPublicationStoreUnsafe
			}
			if !info.IsDir() {
				return true, nil
			}
			nested, nestedErr := os.ReadDir(filepath.Join(directory, name))
			if nestedErr != nil {
				return false, errPublicationStoreUnsafe
			}
			if len(nested) == 0 {
				continue
			}
			return true, nil
		default:
			if isVaultDirectoryName(name) {
				continue
			}
			return true, nil
		}
	}
	return false, nil
}

func isVaultDirectoryName(name string) bool {
	if len(name) != 64 {
		return false
	}
	for index := range len(name) {
		if (name[index] < '0' || name[index] > '9') && (name[index] < 'a' || name[index] > 'f') {
			return false
		}
	}
	return true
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

func (layout publicationStateLayout) forAccount(
	accountDID string,
) (publicationstate.BindingDirectory, error) {
	if accountDID == "" {
		return layout.single()
	}
	return selectSingleDirectory(layout.forAccountAll(accountDID))
}

func (layout publicationStateLayout) forAccountAll(accountDID string) []publicationstate.BindingDirectory {
	if accountDID == "" {
		return layout.directories
	}
	scoped := make([]publicationstate.BindingDirectory, 0, 1)
	legacy := make([]publicationstate.BindingDirectory, 0, 1)
	for _, entry := range layout.directories {
		switch entry.Binding.AccountDID {
		case accountDID:
			scoped = append(scoped, entry)
		case "":
			legacy = append(legacy, entry)
		}
	}
	if len(scoped) != 0 {
		return scoped
	}
	return legacy
}

func selectSingleDirectory(
	directories []publicationstate.BindingDirectory,
) (publicationstate.BindingDirectory, error) {
	switch len(directories) {
	case 0:
		return publicationstate.BindingDirectory{}, errNoLocalVault
	case 1:
		return directories[0], nil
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
	paths platform.Paths,
	accountDID string,
) (resolvedVault, error) {
	requested.AccountDID = accountDID
	if requested.Vault == ([32]byte{}) && requested.Alias == "" && requested.DeviceID == "" {
		layout, layoutErr := readPublicationStateLayout(paths)
		if layoutErr != nil {
			return resolvedVault{}, layoutErr
		}
		if len(layout.forAccountAll(accountDID)) > 1 {
			return resolvedVault{}, errAmbiguousLocalVault
		}
	}
	selected, err := selections.ResolveSelection(ctx, requested)
	if err == nil {
		directory, directoryErr := publicationStateDirectory(paths, selected.Vault, accountDID)
		if directoryErr != nil {
			return resolvedVault{}, directoryErr
		}
		layout, bound, layoutErr := publicationStateKeyLayout(directory, selected.Vault, accountDID)
		if layoutErr != nil {
			return resolvedVault{}, layoutErr
		}
		return resolvedVault{
			Vault: selected.Vault, KeyLayout: layout, Bound: bound,
			Alias: selected.Alias, Origin: pullVaultOrigin(requested), Directory: directory,
		}, nil
	}
	if !errors.Is(err, service.ErrNoVaultSelection) {
		return resolvedVault{}, err
	}
	if requested.Vault != ([32]byte{}) || requested.Alias != "" || requested.DeviceID != "" {
		return resolvedVault{}, err
	}
	layout, layoutErr := readPublicationStateLayout(paths)
	if layoutErr != nil {
		return resolvedVault{}, layoutErr
	}
	stored, selectionErr := layout.forAccount(accountDID)
	switch {
	case selectionErr == nil:
		return resolvedVault{
			Vault: stored.Binding.Vault, KeyLayout: stored.Binding.KeyLayout,
			Bound: true, Origin: pullVaultFromBinding, Directory: stored.Directory,
		}, nil
	case errors.Is(selectionErr, errNoLocalVault):
		return resolvedVault{}, err
	case errors.Is(selectionErr, errAmbiguousLocalVault):
		return resolvedVault{}, errAmbiguousLocalVault
	default:
		return resolvedVault{}, selectionErr
	}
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
		directory, err := publicationStateDirectory(paths, selector.Fingerprint, session.Session.DID)
		if err != nil {
			return resolvedVault{}, publicationStateDirectoryRefusal(command, label, err)
		}
		layout, bound, err := publicationStateKeyLayout(directory, selector.Fingerprint, session.Session.DID)
		if err != nil {
			return resolvedVault{}, publicationStateDirectoryRefusal(command, label, err)
		}
		if !bound {
			layout, _, err = publishedKeyLayoutForVault(
				ctx, command, label, vaults, session, selector.Fingerprint,
			)
			if err != nil {
				return resolvedVault{}, err
			}
		}
		return resolvedVault{
			Vault: selector.Fingerprint, KeyLayout: layout, Bound: bound, Directory: directory,
		}, nil
	}
	if selector.Alias != "" {
		return resolvePublishedAliasVault(ctx, command, label, vaults, session, selector, paths)
	}
	layout, err := readPublicationStateLayout(paths)
	if err != nil {
		return resolvedVault{}, unreadablePositionExit(command, label, pullStoreReason(err))
	}
	stored, err := layout.forAccount(session.Session.DID)
	switch {
	case err == nil:
		return resolvedVault{
			Vault: stored.Binding.Vault, KeyLayout: stored.Binding.KeyLayout,
			Bound: true, Origin: pullVaultFromBinding, Directory: stored.Directory,
		}, nil
	case !errors.Is(err, errNoLocalVault):
		return resolvedVault{}, urfave.Exit(label+" refused: "+err.Error()+"; nothing was changed", 3)
	}
	published, err := vaults(ctx, command, session)
	if err != nil {
		return resolvedVault{}, publishedVaultFailure(command, label, err)
	}
	if published.Vault == ([32]byte{}) {
		return resolvedVault{}, urfave.Exit(
			label+" refused: the published position does not identify one vault; pass --vault to name the "+
				"vault this command acts on; nothing was changed",
			3,
		)
	}
	if published.Registry.Status == service.RegistryUnavailable {
		if err := writeRegistryUnavailable(command, label); err != nil {
			return resolvedVault{}, err
		}
	}
	directory, err := publicationStateDirectory(paths, published.Vault, session.Session.DID)
	if err != nil {
		return resolvedVault{}, publicationStateDirectoryRefusal(command, label, err)
	}
	return resolvedVault{
		Vault: published.Vault, KeyLayout: published.KeyLayout,
		Origin: pullVaultFromProvider, Directory: directory,
	}, nil
}

func publishedKeyLayoutForVault(
	ctx context.Context,
	command *urfave.Command,
	label string,
	vaults pullVaultFactory,
	session pushSession,
	vault [32]byte,
) (publication.KeyLayout, bool, error) {
	published, err := vaults(ctx, command, session)
	switch {
	case errors.Is(err, service.ErrPublicationHeadAbsent):
		return publication.KeyLayoutOriginal, false, nil
	case err != nil:
		return "", false, publishedVaultFailure(command, label, err)
	}
	if published.Registry.Status != service.RegistryVerified {
		return publication.KeyLayoutOriginal, false, nil
	}
	for _, entry := range published.Registry.Vaults {
		if entry.Vault != vault {
			continue
		}
		layout, layoutErr := publication.RegistryEntryLayout(entry)
		if layoutErr != nil {
			return "", false, urfave.Exit(
				label+" refused: the published registry entry for this vault cannot be verified; nothing was changed",
				3,
			)
		}
		return layout, true, nil
	}
	return publication.KeyLayoutOriginal, false, nil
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
		directory, directoryErr := publicationStateDirectory(paths, vault, session.Session.DID)
		if directoryErr != nil {
			return resolvedVault{}, publicationStateDirectoryRefusal(command, label, directoryErr)
		}
		keyLayout, bound, layoutErr := publicationStateKeyLayout(directory, vault, session.Session.DID)
		if layoutErr != nil {
			return resolvedVault{}, publicationStateDirectoryFailure(label, layoutErr)
		}
		return resolvedVault{
			Vault:     vault,
			KeyLayout: keyLayout,
			Bound:     bound,
			Origin:    pullVaultFromAlias,
			Alias:     selector.Alias,
			Directory: directory,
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
	if published.Registry.Status != service.RegistryVerified {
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
		directory, directoryErr := publicationStateDirectory(paths, entry.Vault, session.Session.DID)
		if directoryErr != nil {
			return resolvedVault{}, publicationStateDirectoryRefusal(command, label, directoryErr)
		}
		keyLayout, bound, layoutErr := publicationStateKeyLayout(directory, entry.Vault, session.Session.DID)
		if layoutErr != nil {
			return resolvedVault{}, publicationStateDirectoryRefusal(command, label, layoutErr)
		}
		if !bound {
			keyLayout, layoutErr = publication.RegistryEntryLayout(entry)
			if layoutErr != nil {
				return resolvedVault{}, urfave.Exit(
					label+" refused: the published registry entry for the alias "+
						escapeField(selector.Alias)+" cannot be verified; nothing was changed",
					3,
				)
			}
		}
		return resolvedVault{
			Vault:     entry.Vault,
			KeyLayout: keyLayout,
			Bound:     bound,
			Origin:    pullVaultFromPublishedAlias,
			Alias:     selector.Alias,
			Directory: directory,
		}, nil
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
	if _, err := os.Lstat(filepath.Join(paths.AppStateDir(), "state.db")); err != nil {
		return [32]byte{}, service.ErrNoVaultSelection
	}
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

func publicationStateDirectoryRefusal(command *urfave.Command, label string, err error) error {
	if errors.Is(err, errPublicationStoreUnsafe) && label == "pull" {
		return pullProvisionRefusal(command, err)
	}
	return publicationStateDirectoryFailure(label, err)
}

func publicationStateDirectoryFailure(label string, err error) error {
	switch {
	case errors.Is(err, errPublicationStoreUnsafe):
		return urfave.Exit(
			label+" refused: the local publication state directory is not a private 0700 directory owned by the current user; nothing was changed",
			3,
		)
	case errors.Is(err, errContestedVault), errors.Is(err, errPublicationStoreName):
		return urfave.Exit(label+" refused: "+err.Error()+"; nothing was changed", 3)
	case errors.Is(err, errPublicationStateResidue):
		return urfave.Exit(
			label+" refused: "+err.Error()+"; keep it as evidence and move it aside yourself; nothing was changed",
			3,
		)
	default:
		return urfave.Exit(
			label+" refused: the local publication state directory cannot be inspected; nothing was changed",
			3,
		)
	}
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
		if vault.KeyLayout == publication.KeyLayoutExtra {
			return fmt.Sprintf("vault: %x (adopted from the published registry entry)\n", vault.Vault)
		}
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
