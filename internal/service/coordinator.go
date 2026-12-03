package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/state"
)

type Coordinator struct {
	deps Dependencies
	mu   sync.Mutex
}

func NewCoordinator(deps Dependencies) (*Coordinator, error) {
	if deps.State == nil {
		return nil, errors.New("coordinator state port is required")
	}
	if deps.Clock == nil {
		deps.Clock = time.Now
	}
	return &Coordinator{deps: deps}, nil
}

func (coordinator *Coordinator) Status(ctx context.Context) (Status, error) {
	if err := coordinator.lock(ctx); err != nil {
		return Status{}, err
	}
	defer coordinator.mu.Unlock()
	if coordinator.deps.Config == nil {
		return Status{}, errors.New("coordinator config port is required")
	}
	configuration, err := coordinator.deps.Config.Load(ctx)
	if err != nil {
		return Status{}, err
	}
	selections, err := coordinator.deps.State.VaultSelections(ctx)
	if err != nil {
		return Status{}, err
	}
	latest := make(map[string]TargetStatus, len(configuration.Targets))
	for _, target := range configuration.Targets {
		latest[target.ID] = TargetStatus{
			ID:     target.ID,
			Source: string(target.Source),
			Mode:   target.ModeOrDefault(configuration.Defaults),
			State:  StatusUnknown,
		}
	}
	directories := coordinator.publicationStateBindings()
	layout := make(map[[32]byte]publicationstate.BindingDirectory, len(directories))
	for _, directory := range directories {
		layout[directory.Binding.Vault] = directory
	}
	result := Status{
		Vaults:  make([]VaultSelection, 0, len(selections)),
		Targets: make([]TargetStatus, 0, len(configuration.Targets)),
	}
	for _, selection := range selections {
		resolved := VaultSelection{
			Vault: selection.Vault, DeviceID: selection.DeviceID, Alias: selection.Alias,
			AccountDID: selection.AccountDID,
		}
		if directory, ok := layout[selection.Vault]; ok {
			resolved.Backend = string(directory.Binding.Backend)
			resolved.Layout = publicationVaultLayout(directory.Directory, coordinator.deps.Paths.PublicationStateDir())
		}
		result.Vaults = append(result.Vaults, resolved)
	}
	if len(directories) == 1 {
		result.AdoptedVault = directories[0].Binding.Vault
		result.AdoptedBackend = string(directories[0].Binding.Backend)
		result.AdoptedLayout = publicationVaultLayout(
			directories[0].Directory,
			coordinator.deps.Paths.PublicationStateDir(),
		)
	}
	for _, target := range configuration.Targets {
		result.Targets = append(result.Targets, latest[target.ID])
	}
	sort.Slice(result.Targets, func(i, j int) bool { return result.Targets[i].ID < result.Targets[j].ID })
	return result, nil
}

func (coordinator *Coordinator) publicationStateBindings() []publicationstate.BindingDirectory {
	if coordinator.deps.Paths.StateHome == "" {
		return nil
	}
	directories, err := publicationstate.ReadBindingDirectories(coordinator.deps.Paths.PublicationStateDir())
	if err != nil {
		return nil
	}
	return directories
}

func publicationVaultLayout(directory, root string) string {
	if directory == root {
		return "root"
	}
	return "vault"
}

func (coordinator *Coordinator) selectVault(ctx context.Context, requested VaultSelection) (VaultSelection, error) {
	selections, err := coordinator.deps.State.VaultSelections(ctx)
	if err != nil {
		return VaultSelection{}, err
	}
	if requested.Vault != ([32]byte{}) {
		matches := make([]state.VaultSelection, 0, 1)
		for _, selection := range selections {
			if selection.Vault == requested.Vault &&
				(requested.DeviceID == "" || requested.DeviceID == selection.DeviceID) {
				matches = append(matches, selection)
			}
		}
		return selectScopedVault(matches, requested.AccountDID)
	}
	if requested.Alias != "" {
		if requested.AccountDID == "" {
			return VaultSelection{}, ErrNoVaultSelection
		}
		matches := make([]state.VaultSelection, 0, 1)
		for _, selection := range selections {
			if selection.Alias == requested.Alias && selection.AccountDID == requested.AccountDID &&
				(requested.DeviceID == "" || requested.DeviceID == selection.DeviceID) {
				matches = append(matches, selection)
			}
		}
		return selectScopedVault(matches, "")
	}
	matches := make([]state.VaultSelection, 0, len(selections))
	for _, selection := range selections {
		if requested.DeviceID != "" && selection.DeviceID != requested.DeviceID {
			continue
		}
		if requested.AccountDID != "" && selection.AccountDID != "" &&
			selection.AccountDID != requested.AccountDID {
			continue
		}
		matches = append(matches, selection)
	}
	return selectScopedVault(matches, requested.AccountDID)
}

func selectScopedVault(matches []state.VaultSelection, accountDID string) (VaultSelection, error) {
	if accountDID != "" {
		scoped := make([]state.VaultSelection, 0, 1)
		legacy := make([]state.VaultSelection, 0, 1)
		for _, selection := range matches {
			switch selection.AccountDID {
			case accountDID:
				scoped = append(scoped, selection)
			case "":
				legacy = append(legacy, selection)
			}
		}
		if len(scoped) != 0 {
			return selectSingleVault(scoped)
		}
		return selectSingleVault(legacy)
	}
	return selectSingleVault(matches)
}

func selectSingleVault(matches []state.VaultSelection) (VaultSelection, error) {
	switch len(matches) {
	case 0:
		return VaultSelection{}, ErrNoVaultSelection
	case 1:
		return resolvedSelection(matches[0]), nil
	default:
		return VaultSelection{}, ErrAmbiguousVaultSelection
	}
}

func resolvedSelection(selection state.VaultSelection) VaultSelection {
	return VaultSelection{
		Vault:      selection.Vault,
		DeviceID:   selection.DeviceID,
		Alias:      selection.Alias,
		AccountDID: selection.AccountDID,
	}
}

func (coordinator *Coordinator) VaultSelections(
	ctx context.Context,
) ([]state.VaultSelection, error) {
	if err := coordinator.lock(ctx); err != nil {
		return nil, err
	}
	defer coordinator.mu.Unlock()
	return coordinator.deps.State.VaultSelections(ctx)
}

func (coordinator *Coordinator) ResolveSelection(
	ctx context.Context,
	requested VaultSelection,
) (VaultSelection, error) {
	if err := coordinator.lock(ctx); err != nil {
		return VaultSelection{}, err
	}
	defer coordinator.mu.Unlock()
	return coordinator.selectVault(ctx, requested)
}

func (coordinator *Coordinator) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	coordinator.mu.Lock()
	if err := ctx.Err(); err != nil {
		coordinator.mu.Unlock()
		return err
	}
	return nil
}

func approvedSettings(ctx context.Context, settings SettingsPort, target config.Target) ([]SettingRef, error) {
	policy := target.GNOMEPolicy
	if policy == nil || policy.Approval != config.GNOMEApprovalApproved {
		return nil, fmt.Errorf("%w: target %q has pending category approval", ErrGNOMEReapproval, target.ID)
	}
	if policy.MatrixVersion != matrix.Version {
		return nil, fmt.Errorf("%w: target %q matrix version changed", ErrGNOMEReapproval, target.ID)
	}
	keys, err := matrix.SelectCategories(policy.Categories)
	if err != nil {
		return nil, fmt.Errorf("%w: target %q categories are invalid", ErrGNOMEReapproval, target.ID)
	}
	digest, err := matrix.KeySetDigest(keys)
	if err != nil || hex.EncodeToString(digest[:]) != policy.KeyDigest {
		return nil, fmt.Errorf(
			"%w: target %q key digest does not match stored categories",
			ErrGNOMEReapproval,
			target.ID,
		)
	}
	refs := make([]SettingRef, 0, len(keys))
	for _, key := range keys {
		path, err := settings.Resolve(ctx, target.ID, key.SchemaID, key.Path)
		if err != nil || path == "" {
			return nil, fmt.Errorf("%w: target %q schema path could not be resolved", ErrGNOMEReapproval, target.ID)
		}
		refs = append(refs, SettingRef{SchemaID: key.SchemaID, Path: path, Key: key.Key})
	}
	return refs, nil
}

func targetFromConfig(target config.Target) (model.Target, error) {
	return target.Model()
}
