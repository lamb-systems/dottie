package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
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

const accountClientID = "https://dottie.lamb.systems/client-metadata.json"

type accountSessionOptions struct {
	oauthOptions []atproto.ClientOption
	browser      func(context.Context, string) error
	env          func(string) string
	sessionLock  atproto.SessionLockFunc
}

func accountSessionCommands(openKeyring accountKeyringFactory, options accountSessionOptions) []*urfave.Command {
	if options.browser == nil {
		options.browser = openAuthorizationURL
	}
	if options.env == nil {
		options.env = os.Getenv
	}
	login := &urfave.Command{
		Name: "login",
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "handle", Usage: "account handle", OnlyOnce: true},
			&urfave.BoolFlag{
				Name:     "no-browser",
				Usage:    "print the authorization URL without opening a browser",
				OnlyOnce: true,
			},
			&urfave.StringFlag{Name: "timeout", Usage: "authorization timeout (1s to 15m; default 5m)", OnlyOnce: true},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 0 || command.String("handle") == "" {
				return usageExit("account login requires --handle HANDLE")
			}
			timeout, err := accountLoginTimeout(command.String("timeout"))
			if err != nil {
				return usageExit(err.Error())
			}
			flowContext, cancelSignal := signal.NotifyContext(ctx, os.Interrupt)
			defer cancelSignal()
			flowContext, cancelTimeout := context.WithTimeout(flowContext, timeout)
			defer cancelTimeout()
			client, keyring, err := openAccountOAuthClient(openKeyring, options)
			if err != nil {
				return urfave.Exit(accountKeyringError(err), 1)
			}
			defer keyring.Close()
			flow, err := client.Begin(
				flowContext,
				command.String("handle"),
				atproto.RequestedLoginScopes(),
				atproto.VaultScopes(),
			)
			if err != nil {
				return urfave.Exit(
					"authorization setup failed: "+accountSessionError(
						err,
					)+". no session was stored; retry dottie account login --handle "+escapeField(
						command.String("handle"),
					),
					1,
				)
			}
			defer flow.Close()
			identity := flow.Identity()
			if err := writeCommandOutput(
				command,
				fmt.Sprintf(
					"authorization URL: %s\nhandle: %s\ndid: %s\nissuer: %s\npds: %s\n",
					escapeField(flow.AuthorizationURL()),
					escapeField(identity.Handle),
					escapeField(identity.DID),
					escapeField(identity.Issuer),
					escapeField(identity.PDS),
				),
			); err != nil {
				return err
			}
			if !command.Bool("no-browser") {
				if err := options.browser(ctx, flow.AuthorizationURL()); err != nil {
					fmt.Fprintln(
						command.Root().ErrWriter,
						"dottie: could not open a browser; use the authorization URL printed above",
					)
				}
			}
			session, err := flow.Wait(flowContext)
			if err != nil {
				if errors.Is(err, atproto.ErrSessionPersistenceUncertain) {
					return urfave.Exit(
						"authorization was obtained, but keyring persistence is uncertain; run dottie account status --did "+escapeField(
							identity.DID,
						)+" and dottie account logout --did "+escapeField(
							identity.DID,
						)+" if it is present; otherwise retry login",
						1,
					)
				}
				message := accountSessionError(err)
				return urfave.Exit(
					message+"; no session was stored. retry dottie account login --handle "+escapeField(
						identity.Handle,
					),
					1,
				)
			}
			output := fmt.Sprintf(
				"account authorization stored\nhandle: %s\ndid: %s\nissuer: %s\npds: %s\ngranted scopes: %s\nstatus: dottie account status --did %s\nlogout: dottie account logout --did %s\n",
				escapeField(session.Handle),
				escapeField(session.DID),
				escapeField(session.Issuer),
				escapeField(identity.PDS),
				escapeField(strings.Join(session.Scopes, " ")),
				escapeField(session.DID),
				escapeField(session.DID),
			)
			return writeCommandOutput(command, output)
		},
	}

	targetFlags := func() []urfave.Flag {
		return []urfave.Flag{
			&urfave.StringFlag{Name: "did", Usage: "account DID (offline path)", OnlyOnce: true},
			&urfave.StringFlag{
				Name:     "handle",
				Usage:    "account handle (resolved through read-only discovery)",
				OnlyOnce: true,
			},
		}
	}
	status := &urfave.Command{
		Name: "status",
		Flags: append(
			targetFlags(),
			&urfave.BoolFlag{
				Name:     "refresh",
				Usage:    "refresh the authorization before reporting status",
				OnlyOnce: true,
			},
		),
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("account status accepts no positional arguments")
			}
			did, handle, err := accountTarget(ctx, command, openKeyring, options)
			if err != nil {
				return accountCommandFailure(err)
			}
			client, keyring, err := openAccountOAuthClient(openKeyring, options)
			if err != nil {
				return urfave.Exit(accountKeyringError(err), 1)
			}
			defer keyring.Close()
			status, err := client.LoadSessionStatus(ctx, did)
			if err != nil {
				return accountStatusFailure(err, handle)
			}
			if command.Bool("refresh") {
				if status.State == atproto.SessionStateRefreshPending {
					return urfave.Exit(
						"authorization refresh was interrupted; sign in again; pending local changes are preserved",
						1,
					)
				}
				session, loadErr := client.LoadSession(ctx, did)
				if loadErr != nil {
					return accountRefreshFailure(loadErr, handle, did)
				}
				refreshHandle := handle
				if refreshHandle == "" {
					refreshHandle = session.Handle
				}
				refreshed, identity, refreshErr := client.Refresh(ctx, refreshHandle, session)
				if refreshErr != nil {
					return accountRefreshFailure(refreshErr, refreshHandle, did)
				}
				return writeCommandOutput(
					command,
					renderAccountSession(refreshed, identity.PDS)+"refresh token: present\n",
				)
			}
			if status.State == atproto.SessionStateRefreshPending {
				return writeCommandOutput(
					command,
					fmt.Sprintf(
						"authorization: refresh interrupted; sign in again\nhandle: %s\ndid: %s\nissuer: %s\ntoken endpoint: %s\nscopes: %s\n",
						escapeField(status.Handle),
						escapeField(status.DID),
						escapeField(status.Issuer),
						escapeField(status.TokenEndpoint),
						escapeField(strings.Join(status.Scopes, " ")),
					),
				)
			}
			return writeCommandOutput(
				command,
				fmt.Sprintf(
					"authorization: usable\nhandle: %s\ndid: %s\nissuer: %s\ntoken endpoint: %s\nscopes: %s\nrefresh token: present\n",
					escapeField(status.Handle),
					escapeField(status.DID),
					escapeField(status.Issuer),
					escapeField(status.TokenEndpoint),
					escapeField(strings.Join(status.Scopes, " ")),
				),
			)
		},
	}

	logout := &urfave.Command{
		Name: "logout",
		Flags: append(
			targetFlags(),
			&urfave.BoolFlag{
				Name:     "remote",
				Usage:    "ask the authorization server to revoke the refresh token before local deletion",
				OnlyOnce: true,
			},
		),
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("account logout accepts no positional arguments")
			}
			did, handle, err := accountTarget(ctx, command, openKeyring, options)
			if err != nil {
				return accountCommandFailure(err)
			}
			client, keyring, err := openAccountOAuthClient(openKeyring, options)
			if err != nil {
				return urfave.Exit(accountKeyringError(err), 1)
			}
			defer keyring.Close()
			var session *atproto.Session
			if command.Bool("remote") {
				session, err = client.LoadSession(ctx, did)
				if err != nil {
					return accountLogoutFailure(err, did)
				}
			}
			result, logoutErr := client.Logout(ctx, did, handle, session, command.Bool("remote"))
			if logoutErr != nil {
				if result.RemoteRevocationAccepted {
					return urfave.Exit(
						"revocation request accepted by the authorization server, but local authorization could not be deleted; previously issued access tokens may remain valid until they expire",
						1,
					)
				}
				return accountLogoutFailure(logoutErr, did)
			}
			if result.RemoteRevocationAccepted {
				return writeCommandOutput(
					command,
					"revocation request accepted by the authorization server; previously issued access tokens may remain valid until they expire\nlocal authorization deleted\n",
				)
			}
			return writeCommandOutput(command, "local authorization deleted; no remote revocation was requested\n")
		},
	}
	return []*urfave.Command{login, logout, status}
}

func accountLoginTimeout(value string) (time.Duration, error) {
	if value == "" {
		return 5 * time.Minute, nil
	}
	timeout, err := time.ParseDuration(value)
	if err != nil || timeout < time.Second || timeout > 15*time.Minute {
		return 0, errors.New("--timeout must be between 1s and 15m")
	}
	return timeout, nil
}

func openAuthorizationURL(ctx context.Context, value string) error {
	command := exec.CommandContext(context.WithoutCancel(ctx), "xdg-open", value)
	if err := command.Start(); err != nil {
		return err
	}
	return command.Process.Release()
}

func openAccountOAuthClient(
	openKeyring accountKeyringFactory,
	options accountSessionOptions,
) (*atproto.Client, accountKeyring, error) {
	keyring, err := openKeyring()
	if err != nil {
		return nil, nil, err
	}
	store, ok := keyring.(atproto.SessionStore)
	if !ok {
		_ = keyring.Close()
		return nil, nil, platform.ErrKeyringUnavailable
	}
	lock := options.sessionLock
	if lock == nil {
		lock = accountFileSessionLock(options.env)
	}
	clientOptions := append([]atproto.ClientOption(nil), options.oauthOptions...)
	clientOptions = append(clientOptions, atproto.WithSessionLock(lock))
	client, err := atproto.NewClient(accountClientID, store, clientOptions...)
	if err != nil {
		_ = keyring.Close()
		return nil, nil, err
	}
	return client, keyring, nil
}

func newAuthorizedAccountClient(keyring accountKeyring, env func(string) string) (*atproto.Client, error) {
	store, ok := keyring.(atproto.SessionStore)
	if !ok {
		return nil, errors.New("keyring cannot load account sessions")
	}
	return atproto.NewClient(accountClientID, store, atproto.WithSessionLock(accountFileSessionLock(env)))
}

func accountFileSessionLock(env func(string) string) atproto.SessionLockFunc {
	return func(_ context.Context, _ string) (func() error, error) {
		lock, err := platform.LockFile(platform.SessionLockPath(env))
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, atproto.ErrSessionBusy
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", atproto.ErrSessionLockUnavailable, err)
		}
		return lock.Close, nil
	}
}

func accountTarget(
	ctx context.Context,
	command *urfave.Command,
	openKeyring accountKeyringFactory,
	options accountSessionOptions,
) (string, string, error) {
	did := command.String("did")
	handle := command.String("handle")
	if !command.IsSet("did") && !command.IsSet("handle") {
		configured, err := loadDefaultAccountDID(options.env)
		if err != nil {
			return "", "", err
		}
		did = configured
	}
	if (did == "") == (handle == "") {
		return "", "", usageExit("provide exactly one of --did or --handle")
	}
	if did != "" {
		return did, "", nil
	}
	client, keyring, err := openAccountOAuthClient(openKeyring, options)
	if err != nil {
		return "", "", err
	}
	defer keyring.Close()
	identity, err := client.Discover(ctx, handle)
	if err != nil {
		return "", "", err
	}
	return identity.DID, identity.Handle, nil
}

func accountStatusFailure(err error, handle string) error {
	switch {
	case errors.Is(err, atproto.ErrSessionNotFound):
		if handle == "" {
			return urfave.Exit("not signed in; run dottie account login --handle HANDLE", 1)
		}
		return urfave.Exit("not signed in; run dottie account login --handle "+escapeField(handle), 1)
	case errors.Is(err, platform.ErrKeyringLocked):
		return urfave.Exit("keyring is locked; unlock it and retry; pending local changes are preserved", 1)
	case errors.Is(err, platform.ErrKeyringUnavailable):
		return urfave.Exit(
			"keyring is unavailable; start or unlock the desktop keyring and retry; pending local changes are preserved",
			1,
		)
	default:
		return urfave.Exit(
			"stored account session is corrupt or unusable; run dottie account login --handle "+accountHandleOrPlaceholder(
				handle,
			),
			1,
		)
	}
}

func accountRefreshFailure(err error, handle, did string) error {
	if errors.Is(err, atproto.ErrSessionPersistenceUncertain) {
		return urfave.Exit(
			"authorization refresh completed but keyring persistence is uncertain; run dottie account status --did "+escapeField(
				did,
			)+" and dottie account logout --did "+escapeField(
				did,
			)+" if it is not usable; pending local changes are preserved",
			1,
		)
	}
	message := accountSessionError(err)
	if errors.Is(err, platform.ErrKeyringLocked) {
		message = "keyring is locked; unlock it and retry"
	}
	if errors.Is(err, platform.ErrKeyringUnavailable) {
		message = "keyring is unavailable; start or unlock it and retry"
	}
	if errors.Is(err, atproto.ErrSessionRefreshPending) {
		message = "authorization refresh was interrupted; sign in again"
	}
	var discoveryError *atproto.DiscoveryError
	if errors.Is(err, atproto.ErrSessionBusy) || errors.Is(err, atproto.ErrSessionLockUnavailable) ||
		errors.Is(err, platform.ErrKeyringLocked) ||
		errors.Is(err, platform.ErrKeyringUnavailable) ||
		errors.As(err, &discoveryError) {
		return urfave.Exit(message+"; pending local changes are preserved", 1)
	}
	return urfave.Exit(
		message+"; pending local changes are preserved; run dottie account login --handle "+accountHandleOrPlaceholder(
			handle,
		),
		1,
	)
}

func accountLogoutFailure(err error, did string) error {
	message := accountSessionError(err)
	switch {
	case errors.Is(err, atproto.ErrSessionRefreshPending):
		message = "remote logout requires a usable session; refresh was interrupted. remove it locally with dottie account logout --did " + escapeField(
			did,
		)
	case errors.Is(err, atproto.ErrSessionUnavailable):
		message = "remote logout requires a usable session; remove the corrupt local item with dottie account logout --did " + escapeField(
			did,
		)
	case errors.Is(err, atproto.ErrSessionNotFound):
		message = "no usable session for remote logout; local logout is available with dottie account logout --did " + escapeField(
			did,
		)
	case errors.Is(err, platform.ErrKeyringLocked):
		message = "keyring is locked; unlock it and retry"
	case errors.Is(err, platform.ErrKeyringUnavailable):
		message = "keyring is unavailable; start or unlock it and retry"
	case errors.Is(err, atproto.ErrSessionLockUnavailable):
		message = atproto.ErrSessionLockUnavailable.Error()
	}
	return urfave.Exit(message, 1)
}

func accountCommandFailure(err error) error {
	if _, ok := errors.AsType[urfave.ExitCoder](err); ok {
		return err
	}
	return urfave.Exit(accountSessionError(err), 1)
}

func accountKeyringError(err error) string {
	return keyringError(err)
}

func accountSessionError(err error) string {
	var endpointError *atproto.OAuthEndpointError
	var discoveryError *atproto.DiscoveryError
	var scopeError *atproto.ScopeError
	switch {
	case errors.Is(err, atproto.ErrSessionBusy):
		return atproto.ErrSessionBusy.Error()
	case errors.Is(err, atproto.ErrSessionRefreshPending):
		return atproto.ErrSessionRefreshPending.Error()
	case errors.Is(err, atproto.ErrSessionRelocated), errors.Is(err, atproto.ErrAuthMethodRelocated):
		return atproto.ErrSessionRelocated.Error()
	case errors.Is(err, atproto.ErrRevocationUnsupported):
		return atproto.ErrRevocationUnsupported.Error()
	case errors.Is(err, atproto.ErrSessionLockUnavailable):
		return atproto.ErrSessionLockUnavailable.Error()
	case errors.Is(err, context.Canceled):
		return "authorization canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "authorization timed out"
	case errors.Is(err, platform.ErrKeyringLocked):
		return "keyring is locked"
	case errors.Is(err, platform.ErrKeyringUnavailable):
		return "keyring is unavailable"
	case errors.Is(err, atproto.ErrSessionNotFound):
		return "no stored account session"
	case errors.Is(err, atproto.ErrSessionPersistenceUncertain):
		return "authorization was obtained but keyring persistence is uncertain"
	case errors.As(err, &scopeError):
		return "authorization grant did not match the requested scopes"
	case errors.As(err, &discoveryError):
		return "account discovery failed; check the network and provider, then retry"
	case errors.As(err, &endpointError):
		return endpointError.Error()
	default:
		return "OAuth discovery or request failed"
	}
}

func accountHandleOrPlaceholder(handle string) string {
	if handle == "" {
		return "HANDLE"
	}
	return escapeField(handle)
}

func renderAccountSession(session *atproto.Session, pds string) string {
	return fmt.Sprintf(
		"authorization: usable\nhandle: %s\ndid: %s\nissuer: %s\npds: %s\ntoken endpoint: %s\nscopes: %s\n",
		escapeField(session.Handle),
		escapeField(session.DID),
		escapeField(session.Issuer),
		escapeField(pds),
		escapeField(session.TokenEndpoint),
		escapeField(strings.Join(session.Scopes, " ")),
	)
}

type accountKeyring interface {
	Close() error
}

type accountKeyringFactory func() (accountKeyring, error)

type bootstrapCoordinator interface {
	PreflightVault(context.Context, [32]byte) (publication.KeyLayout, error)
	InitializeVault(context.Context, service.BootstrapRequest) (service.BootstrapResult, error)
	VaultSelections(context.Context) ([]state.VaultSelection, error)
}

type bootstrapFactory func(context.Context, *urfave.Command) (bootstrapCoordinator, func(), error)

func runAccount(args []string, stdout, stderr io.Writer, openKeyring accountKeyringFactory) int {
	exitCode := 0
	root := newAccountCommand(stdout, stderr, openKeyring, &exitCode)
	arguments := append([]string{"account"}, args...)
	ctx := context.Background()
	if err := root.Run(ctx, arguments); err != nil && exitCode == 0 {
		root.ExitErrHandler(ctx, root, err)
	}
	return exitCode
}

func newAccountCommand(stdout, stderr io.Writer, openKeyring accountKeyringFactory, exitCode *int) *urfave.Command {
	return newAccountCommandWithSession(
		stdout,
		stderr,
		openKeyring,
		exitCode,
		accountSessionOptions{browser: openAuthorizationURL, env: os.Getenv},
	)
}

func newAccountCommandWithSession(
	stdout, stderr io.Writer,
	openKeyring accountKeyringFactory,
	exitCode *int,
	sessionOptions accountSessionOptions,
) *urfave.Command {
	if sessionOptions.env == nil {
		sessionOptions.env = os.Getenv
	}
	return newAccountCommandWithFactories(stdout, stderr, openKeyring, exitCode, sessionOptions,
		productionBootstrapFactory(openKeyring, sessionOptions.env))
}

func newAccountCommandWithFactories(
	stdout, stderr io.Writer,
	openKeyring accountKeyringFactory,
	exitCode *int,
	sessionOptions accountSessionOptions,
	bootstrapFactory bootstrapFactory,
) *urfave.Command {
	if sessionOptions.env == nil {
		sessionOptions.env = os.Getenv
	}
	usageHandler := func(_ context.Context, _ *urfave.Command, err error, _ bool) error {
		return urfave.Exit("usage: "+escapeField(err.Error()), 2)
	}
	configure := func(command *urfave.Command) *urfave.Command {
		command.Suggest = false
		command.DefaultCommand = ""
		command.UseShortOptionHandling = false
		command.EnableShellCompletion = false
		command.ReadArgsFromStdin = false
		command.OnUsageError = usageHandler
		return command
	}
	deviceIDFlag := &urfave.StringFlag{Name: "device-id", Usage: "device identifier", OnlyOnce: true}
	vaultNameFlag := &urfave.StringFlag{Name: "vault-name", Usage: "vault name", OnlyOnce: true}
	aliasFlag := &urfave.StringFlag{
		Name:     "alias",
		Usage:    "optional lowercase label for --vault, published in the vault registry",
		OnlyOnce: true,
	}

	bootstrap := configure(&urfave.Command{
		Name: "bootstrap",
		Flags: []urfave.Flag{
			vaultNameFlag, deviceIDFlag, aliasFlag,
			&urfave.StringFlag{Name: "did", Usage: "signed-in account DID", OnlyOnce: true},
			&urfave.StringFlag{Name: "handle", Usage: "signed-in account handle", OnlyOnce: true},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 0 || command.String("vault-name") == "" || command.String("device-id") == "" {
				return usageExit("account bootstrap requires --vault-name and --device-id")
			}
			didSet := command.IsSet("did")
			handleSet := command.IsSet("handle")
			if !didSet && !handleSet {
				configured, err := loadDefaultAccountDID(sessionOptions.env)
				if err != nil {
					return err
				}
				if configured != "" {
					if err := command.Set("did", configured); err != nil {
						return err
					}
					didSet = true
				}
			}
			if didSet == handleSet || didSet && command.String("did") == "" ||
				handleSet && command.String("handle") == "" {
				return usageExit(
					"account bootstrap requires a configured default account DID or exactly one non-empty --did or --handle",
				)
			}
			coordinator, closeResources, err := bootstrapFactory(ctx, command)
			if err != nil {
				return urfave.Exit("cannot prepare authenticated bootstrap provider", 1)
			}
			defer closeResources()
			vault, err := service.MintVaultIdentity(command.String("vault-name"))
			if err != nil {
				return urfave.Exit("account bootstrap could not mint a local vault identity", 1)
			}
			layout, err := coordinator.PreflightVault(ctx, vault)
			if err != nil {
				if errors.Is(err, atproto.ErrDottieVaultPresent) {
					return urfave.Exit(
						"account bootstrap refused: this vault fingerprint is already published",
						3,
					)
				}
				if errors.Is(err, atproto.ErrDottiePublicationPresent) {
					return urfave.Exit(
						"account bootstrap requires an account with no existing legacy Dottie publication; this account already holds one",
						3,
					)
				}
				if errors.Is(err, atproto.ErrDottieRegistryGrantRequired) {
					return urfave.Exit(
						"account bootstrap refused: an additional vault requires the "+publication.RegistryNSID+
							" grant; sign in again with that scope; nothing was changed",
						3,
					)
				}
				return urfave.Exit(
					"account bootstrap could not verify whether the account holds a Dottie publication",
					3,
				)
			}
			if layout == publication.KeyLayoutOriginal {
				paths, resolveErr := platform.Resolve(sessionOptions.env)
				if resolveErr != nil {
					return urfave.Exit("account bootstrap could not inspect the local publication state", 1)
				}
				pending, pendingErr := otherOriginalBinding(ctx, coordinator, paths, command.String("did"), vault)
				if pendingErr != nil {
					return urfave.Exit("account bootstrap could not inspect the local publication state", 1)
				}
				if pending {
					return urfave.Exit(
						"account bootstrap refused: this account already has an unpublished original vault; "+
							"publish it before bootstrapping another; nothing was changed",
						3,
					)
				}
			}
			alias, fromName, aliasErr := bootstrapAlias(command)
			if aliasErr != nil {
				return aliasErr
			}
			result, initializeErr := coordinator.InitializeVault(ctx, service.BootstrapRequest{
				VaultName:     command.String("vault-name"),
				Vault:         vault,
				KeyLayout:     layout,
				DeviceID:      command.String("device-id"),
				Alias:         alias,
				AliasFromName: fromName,
				AccountDID:    command.String("did"),
			})
			if initializeErr != nil {
				if result.Outcome == service.BootstrapNotRecorded {
					if err := writeCommandOutput(command, renderBootstrapOutcome(result)); err != nil {
						return err
					}
					return urfave.Exit(
						"bootstrap recorded no local vault; nothing was published",
						3,
					)
				}
				return urfave.Exit("bootstrap could not proceed", 1)
			}
			if result.Outcome != service.BootstrapLocalIdentityRecorded {
				return urfave.Exit("bootstrap did not record the local vault identity", 4)
			}
			paths, err := platform.Resolve(sessionOptions.env)
			if err == nil {
				err = recordBootstrapBinding(paths, result.Vault, layout, command.String("did"))
			}
			if err != nil {
				_ = writeCommandOutput(command, renderBootstrapOutcome(result))
				return urfave.Exit(
					fmt.Sprintf(
						"bootstrap recorded the local vault selection %x but could not record its publication binding; nothing was published",
						result.Vault,
					),
					4,
				)
			}
			return writeCommandOutput(command, renderBootstrapOutcome(result))
		},
	})

	sessionCommands := accountSessionCommands(openKeyring, sessionOptions)
	for _, command := range sessionCommands {
		configure(command)
	}
	defaultAccount := configure(newAccountDefaultCommand(openKeyring, sessionOptions))

	root := configure(&urfave.Command{
		Name:     "account",
		Commands: append([]*urfave.Command{bootstrap, defaultAccount}, sessionCommands...),
		Action: func(_ context.Context, _ *urfave.Command) error {
			return usageExit("expected login, logout, status, default or bootstrap")
		},
		Writer: stdout, ErrWriter: stderr,
	})
	root.Writer = stdout
	root.ErrWriter = stderr
	root.ExitErrHandler = func(_ context.Context, command *urfave.Command, err error) {
		code := 1
		if exitError, ok := errors.AsType[urfave.ExitCoder](err); ok {
			code = exitError.ExitCode()
		}
		if !slices.Contains([]int{1, 2, 3, 4}, code) {
			code = 1
		}
		if message := escapeErrorMessage(err.Error()); message != "" {
			fmt.Fprintf(command.ErrWriter, "dottie: %s\n", message)
		}
		*exitCode = code
	}
	return root
}

func otherOriginalBinding(
	ctx context.Context,
	coordinator bootstrapCoordinator,
	paths platform.Paths,
	did string,
	vault [32]byte,
) (bool, error) {
	directories, err := publicationstate.ReadBindingDirectories(paths.PublicationStateDir())
	if err != nil {
		return false, err
	}
	bindings := make(map[[32]byte]publicationstate.Binding, len(directories))
	for _, directory := range directories {
		bindings[directory.Binding.Vault] = directory.Binding
	}
	selections, err := coordinator.VaultSelections(ctx)
	if err != nil {
		return false, err
	}
	for _, selection := range selections {
		if selection.AccountDID != did || selection.Vault == vault {
			continue
		}
		binding, bound := bindings[selection.Vault]
		if !bound || binding.KeyLayout == publication.KeyLayoutOriginal {
			return true, nil
		}
	}
	return false, nil
}

func recordBootstrapBinding(
	paths platform.Paths,
	vault [32]byte,
	layout publication.KeyLayout,
	did string,
) error {
	directory, err := publicationStateDirectory(paths, vault, did)
	if err != nil {
		return publicationStateDirectoryFailure("bootstrap", err)
	}
	store, err := openPublicationPositionStore(directory, publicationstate.Binding{
		AccountDID: did,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + did,
		Vault:      vault,
		KeyLayout:  layout,
	})
	if err != nil {
		return err
	}
	return store.Close()
}

func productionBootstrapFactory(openKeyring accountKeyringFactory, env func(string) string) bootstrapFactory {
	return func(ctx context.Context, command *urfave.Command) (bootstrapCoordinator, func(), error) {
		paths, err := platform.Resolve(env)
		if err != nil {
			return nil, func() {}, err
		}
		store, err := state.Open(paths)
		if err != nil {
			return nil, func() {}, err
		}
		keyring, err := openKeyring()
		if err != nil {
			_ = store.Close()
			return nil, func() {}, err
		}
		closeResources := func() { _ = keyring.Close(); _ = store.Close() }
		client, err := newAuthorizedAccountClient(keyring, env)
		if err != nil {
			closeResources()
			return nil, func() {}, err
		}
		var identity atproto.Identity
		if command.IsSet("handle") {
			identity, err = client.Discover(ctx, command.String("handle"))
		} else {
			var session *atproto.Session
			session, err = client.LoadSession(ctx, command.String("did"))
			if err == nil {
				identity, err = client.Discover(ctx, session.Handle)
				if err == nil && identity.DID != command.String("did") {
					err = errors.New("discovered identity differs from requested DID")
				}
			}
		}
		if err != nil || identity.DID == "" {
			closeResources()
			if err == nil {
				err = errors.New("account identity is unavailable")
			}
			return nil, func() {}, err
		}
		if err := command.Set("did", identity.DID); err != nil {
			closeResources()
			return nil, func() {}, err
		}
		session, err := client.LoadSession(ctx, identity.DID)
		if err != nil {
			closeResources()
			return nil, func() {}, err
		}
		api, err := atproto.NewSessionAPIClient(client, identity, identity.Handle, session)
		if err != nil {
			closeResources()
			return nil, func() {}, err
		}
		transport := atproto.NewATClientTransport(api)
		port := sessionGenesisPreflight{
			identity: identity, transport: transport, session: session,
		}
		coordinator, err := service.NewCoordinator(service.Dependencies{
			State: store, GenesisPreflight: port, Paths: paths,
			Clock: time.Now,
		})
		if err != nil {
			closeResources()
			return nil, func() {}, err
		}
		return coordinator, closeResources, nil
	}
}

type sessionGenesisPreflight struct {
	identity  atproto.Identity
	transport atproto.Transport
	session   *atproto.Session
}

func (port sessionGenesisPreflight) Preflight(
	ctx context.Context,
	vault [32]byte,
) (publication.KeyLayout, error) {
	if port.transport == nil || !discoveredIdentityUsable(port.identity) {
		return "", errors.New("authenticated genesis provider wiring is unavailable")
	}
	layout, err := atproto.PreflightPublicationLayout(ctx, atproto.RevisionReader{
		Transport: port.transport, Budgets: atproto.DefaultBudgets(), DIDDocumentID: port.identity.DIDDocumentID,
		VerificationMethods: append([]atproto.VerificationMethod(nil), port.identity.VerificationMethods...),
	}, port.transport, port.identity.DID, vault)
	if err != nil {
		return "", err
	}
	if layout == publication.KeyLayoutExtra && !port.registryGranted() {
		return "", atproto.ErrDottieRegistryGrantRequired
	}
	return layout, nil
}

func (port sessionGenesisPreflight) registryGranted() bool {
	return port.session != nil && atproto.HasRegistryScope(port.session.Scopes)
}

func renderBootstrapOutcome(result service.BootstrapResult) string {
	rendered := fmt.Sprintf(
		"bootstrap: %s\nvault fingerprint: %x\n",
		escapeField(string(result.Outcome)),
		result.Vault,
	)
	if result.AliasDropped {
		return rendered + "vault alias: none (the vault name is already an alias in this account; pass --alias to choose another)\n"
	}
	if result.Alias == "" {
		return rendered + "vault alias: none (pass --alias to select this vault with --vault alias; an alias is published)\n"
	}
	return rendered + "vault alias: " + escapeField(result.Alias) + " (published in the vault registry)\n"
}

func bootstrapAlias(command *urfave.Command) (string, bool, error) {
	if command.IsSet("alias") {
		alias := command.String("alias")
		if err := publication.ValidateAlias(alias); err != nil {
			return "", false, usageExit(
				"--alias must be 1 to " + strconv.Itoa(publication.MaxAliasBytes) +
					" lowercase letters, digits, dashes or underscores, starting with a letter or digit",
			)
		}
		return alias, false, nil
	}
	name := command.String("vault-name")
	if publication.ValidateAlias(name) == nil {
		return name, true, nil
	}
	return "", false, nil
}
func parseVaultFingerprint(value string) ([32]byte, error) {
	var fingerprint [32]byte
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(fingerprint) {
		return fingerprint, errors.New("invalid vault fingerprint")
	}
	copy(fingerprint[:], decoded)
	return fingerprint, nil
}

func decodeFixedHex(value string, length int) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != length {
		return nil, errors.New("invalid hexadecimal value")
	}
	return decoded, nil
}

func keyringError(err error) string {
	switch {
	case errors.Is(err, platform.ErrKeyringLocked):
		return "keyring is locked"
	case errors.Is(err, platform.ErrKeyringItemNotFound):
		return "keyring item was not found"
	case errors.Is(err, platform.ErrKeyringUnavailable):
		return "keyring is unavailable"
	default:
		return "keyring operation failed"
	}
}

func discoveredIdentityUsable(identity atproto.Identity) bool {
	return identity.DID != "" && identity.DIDDocumentID != "" && len(identity.VerificationMethods) != 0
}

var (
	errNoAuthorizedAccount = errors.New(
		"no account is authorised locally; run dottie account login --handle HANDLE, or pass --did DID or --handle HANDLE",
	)
	errAccountDIDConfiguration = errors.New("the configured default account DID cannot be read")
	errAccountHandleResolution = errors.New("the requested account handle cannot be resolved")
)

type ambiguousAccountError struct {
	Accounts int
}

func (e *ambiguousAccountError) Error() string {
	return fmt.Sprintf(
		"%d accounts are authorised locally; --did or --handle is required to choose the account this command acts on",
		e.Accounts,
	)
}

type accountDIDSelection struct {
	DID      string
	Origin   string
	Sessions []string
}

type accountDIDSource func(context.Context, string) (accountDIDSelection, error)

const (
	accountDIDConfigured = "the configured default"
	accountDIDSession    = "the only authorised session"
)

func openAuthorizedClient(
	openKeyring accountKeyringFactory,
	env func(string) string,
) (*atproto.Client, func(), error) {
	keyring, err := openKeyring()
	if err != nil {
		return nil, nil, err
	}
	client, err := newAuthorizedAccountClient(keyring, env)
	if err != nil {
		_ = keyring.Close()
		return nil, nil, err
	}
	return client, func() { _ = keyring.Close() }, nil
}

func productionAccountDIDSource(openKeyring accountKeyringFactory, env func(string) string) accountDIDSource {
	handleFailure := func(err error) (accountDIDSelection, error) {
		return accountDIDSelection{}, fmt.Errorf("%w: %w", errAccountHandleResolution, err)
	}
	return func(ctx context.Context, handle string) (accountDIDSelection, error) {
		if handle != "" {
			client, closeClient, err := openAuthorizedClient(openKeyring, env)
			if err != nil {
				return handleFailure(err)
			}
			defer closeClient()
			identity, err := client.Discover(ctx, handle)
			if err != nil {
				return handleFailure(err)
			}
			return accountDIDSelection{DID: identity.DID}, nil
		}
		paths, err := platform.Resolve(env)
		if err != nil {
			return accountDIDSelection{}, fmt.Errorf("%w: %v", errAccountDIDConfiguration, err)
		}
		configuration, err := config.Load(paths)
		if err != nil {
			return accountDIDSelection{}, fmt.Errorf("%w: %v", errAccountDIDConfiguration, err)
		}
		if configuration.DefaultDID != "" {
			return accountDIDSelection{DID: configuration.DefaultDID, Origin: accountDIDConfigured}, nil
		}
		client, closeClient, err := openAuthorizedClient(openKeyring, env)
		if err != nil {
			return accountDIDSelection{}, err
		}
		defer closeClient()
		sessions, err := client.ListSessionDIDs(ctx)
		if err != nil {
			return accountDIDSelection{}, err
		}
		return accountDIDSelection{Sessions: sessions}, nil
	}
}

func resolveAccountDID(ctx context.Context, command *urfave.Command, source accountDIDSource) (string, error) {
	if command.String("did") != "" {
		return "", nil
	}
	selection, err := source(ctx, command.String("handle"))
	if err != nil {
		return "", err
	}
	selectDID := func(did, origin string) (string, error) {
		if err := command.Set("did", did); err != nil {
			return "", err
		}
		return origin, nil
	}
	if selection.DID != "" {
		return selectDID(selection.DID, selection.Origin)
	}
	switch len(selection.Sessions) {
	case 0:
		return "", errNoAuthorizedAccount
	case 1:
		return selectDID(selection.Sessions[0], accountDIDSession)
	}
	return "", &ambiguousAccountError{Accounts: len(selection.Sessions)}
}

func accountDIDRefusal(label string, err error) error {
	message := "the stored account sessions cannot be listed; pass --did DID"
	var ambiguous *ambiguousAccountError
	switch {
	case errors.Is(err, errNoAuthorizedAccount), errors.As(err, &ambiguous),
		errors.Is(err, errAccountDIDConfiguration):
		message = err.Error()
	case errors.Is(err, errAccountHandleResolution):
		message = accountSessionError(err) + "; pass --did DID"
	}
	return urfave.Exit(label+" refused: "+message, 3)
}

func renderResolvedAccount(did, origin string) string {
	return "account: " + escapeField(did) + " (resolved from " + origin + "; --did was omitted)\n"
}

func writeResolvedAccount(command *urfave.Command, origin string) error {
	if origin == "" {
		return nil
	}
	return writeCommandOutput(command, renderResolvedAccount(command.String("did"), origin))
}

var (
	errPublicationStoreUnsafe = errors.New(
		"the publication position store is not a private 0700 directory owned by the current user",
	)
	errPublicationStoreCreation = errors.New("the publication position store directory cannot be created")
	errPublicationStoreName     = errors.New(
		"the publication position store directory does not match its vault binding",
	)
)

func checkPublicationStoreDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errPublicationStoreUnsafe
	}
	return verifyPublicationStoreDirectory(info)
}

func provisionPublicationStoreDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return errPublicationStoreCreation
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			return errPublicationStoreCreation
		}
		info, err = os.Lstat(directory)
		if err != nil {
			return errPublicationStoreCreation
		}
	}
	if err != nil {
		return errPublicationStoreUnsafe
	}
	return verifyPublicationStoreDirectory(info)
}

func verifyPublicationStoreDirectory(info os.FileInfo) error {
	if !privateOwnedDirectory(info) {
		return errPublicationStoreUnsafe
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errPublicationStoreUnsafe
	}
	return nil
}

func openPublicationPositionStore(directory string, binding publicationstate.Binding) (*publicationstate.Store, error) {
	if name := filepath.Base(directory); isVaultDirectoryName(name) &&
		name != fmt.Sprintf("%x", binding.Vault) {
		return nil, errPublicationStoreName
	}
	if err := provisionPublicationStoreDirectory(directory); err != nil {
		return nil, err
	}
	return publicationstate.Open(directory, binding)
}

func writeRebuildRequiredHint(command *urfave.Command, err error, directory string) {
	if !publicationstate.IsRebuildRequired(err) {
		return
	}
	writer := command.Root().ErrWriter
	fmt.Fprintln(
		writer,
		"dottie: the local publication state was written by an older build and is not upgraded in place",
	)
	fmt.Fprintf(writer, "dottie: local state: %s\n", escapeField(directory))
	fmt.Fprintln(writer, "dottie: it was left unchanged by this run")
	fmt.Fprintln(
		writer,
		"dottie: keep it until you no longer need it: journal.db and its apply backups may hold the only copies of the preimage for an interrupted apply",
	)
	rows, rowsErr := publicationstate.LiveJournalRows(directory)
	if rowsErr == nil && rows > 0 {
		fmt.Fprintln(writer, "dottie: live apply journal rows are recorded there")
		fmt.Fprintln(
			writer,
			"dottie: resolve them with a build that wrote them, or keep the directory as evidence; nothing here deletes it",
		)
	}
	fmt.Fprintln(
		writer,
		"dottie: a rebuild means a fresh state directory, not an in-place change; move the old one aside yourself when you have kept what you need",
	)
}

func privateOwnedDirectory(info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return false
	}
	return info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}
