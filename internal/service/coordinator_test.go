package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/state"
)

type memoryConfig struct {
	value config.Config
	token config.Token
}

func (store *memoryConfig) Load(context.Context) (config.Config, error) { return store.value, nil }

func (store *memoryConfig) Snapshot(context.Context) (config.Snapshot, error) {
	return config.Snapshot{Config: store.value, Token: store.token}, nil
}

func (store *memoryConfig) Update(
	_ context.Context,
	expected config.Token,
	mutate func(config.Config) (config.Config, error),
) (config.Snapshot, error) {
	if store.token != expected {
		return config.Snapshot{}, config.ErrConfigStale
	}
	updated, err := mutate(store.value)
	if err != nil {
		return config.Snapshot{}, err
	}
	if err := updated.Validate(); err != nil {
		return config.Snapshot{}, err
	}
	store.value = updated
	store.token[0]++
	return config.Snapshot{Config: store.value, Token: store.token}, nil
}

func openCoordinatorState(t *testing.T) *state.Store {
	store, _ := openCoordinatorStateWithPaths(t)
	return store
}

func openCoordinatorStateWithPaths(t *testing.T) (*state.Store, platform.Paths) {
	t.Helper()
	root := t.TempDir()
	paths := platform.Paths{Home: root + "/home", StateHome: root + "/state", CacheHome: root + "/cache"}
	store, err := state.Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	return store, paths
}

func TestStatusReturnsSortedTargetsWithoutRemoteAccess(t *testing.T) {
	store := openCoordinatorState(t)
	configuration := config.Default()
	configuration.Targets = []config.Target{
		{
			ID:     "z-target",
			Source: model.SourceFiles,
			Root:   &config.Root{Base: model.RootHome, Path: "z", Kind: model.SelectionDirectory},
		},
		{
			ID:     "a-target",
			Source: model.SourceFiles,
			Root:   &config.Root{Base: model.RootHome, Path: "a", Kind: model.SelectionDirectory},
		},
	}
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: configuration}, State: store})
	require.NoError(t, err)
	status, err := coordinator.Status(context.Background())
	require.NoError(t, err)
	require.Len(t, status.Targets, 2)
	assert.Equal(t, "a-target", status.Targets[0].ID)
	assert.Equal(t, StatusUnknown, status.Targets[0].State)
	assert.Equal(t, config.Review, status.Targets[0].Mode)
	assert.Equal(t, "z-target", status.Targets[1].ID)
}

func TestVaultSelectionResolvesALocalAliasWithinItsAccount(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1, Alias: "work", AccountDID: "did:plc:one",
	}))
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{2}, DeviceID: "device-a", RecordedAt: 2, Alias: "home", AccountDID: "did:plc:one",
	}))

	selected, err := coordinator.selectVault(ctx, VaultSelection{Alias: "work", AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{1}, selected.Vault)
	assert.Equal(t, "work", selected.Alias)

	_, err = coordinator.selectVault(ctx, VaultSelection{Alias: "work", AccountDID: "did:plc:two"})
	require.ErrorIs(t, err, ErrNoVaultSelection, "an alias does not cross accounts")

	_, err = coordinator.selectVault(ctx, VaultSelection{Alias: "work"})
	require.ErrorIs(t, err, ErrNoVaultSelection, "an unscoped alias selects nothing")

	_, err = coordinator.selectVault(ctx, VaultSelection{Alias: "missing", AccountDID: "did:plc:one"})
	require.ErrorIs(t, err, ErrNoVaultSelection)

	_, err = coordinator.selectVault(ctx, VaultSelection{
		Alias: "work", AccountDID: "did:plc:one", DeviceID: "device-b",
	})
	require.ErrorIs(t, err, ErrNoVaultSelection, "the device filter applies to an alias")
}

func TestVaultSelectionRequiresExplicitChoiceWhenAmbiguous(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	require.NoError(
		t,
		store.PutVaultSelection(
			context.Background(),
			state.VaultSelection{Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1},
		),
	)
	require.NoError(
		t,
		store.PutVaultSelection(
			context.Background(),
			state.VaultSelection{Vault: [32]byte{2}, DeviceID: "device-b", RecordedAt: 2},
		),
	)
	_, err = coordinator.selectVault(context.Background(), VaultSelection{})
	require.ErrorIs(t, err, ErrAmbiguousVaultSelection)
	selected, err := coordinator.selectVault(context.Background(), VaultSelection{Vault: [32]byte{2}})
	require.NoError(t, err)
	assert.Equal(t, VaultSelection{Vault: [32]byte{2}, DeviceID: "device-b"}, selected)
}

func TestVaultSelectionScopesTheNoSelectorBranchByAccount(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1, AccountDID: "did:plc:one",
	}))
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{2}, DeviceID: "device-b", RecordedAt: 2, AccountDID: "did:plc:two",
	}))

	first, err := coordinator.selectVault(ctx, VaultSelection{AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{1}, first.Vault)

	second, err := coordinator.selectVault(ctx, VaultSelection{AccountDID: "did:plc:two"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{2}, second.Vault)

	_, err = coordinator.selectVault(ctx, VaultSelection{})
	require.ErrorIs(t, err, ErrAmbiguousVaultSelection)
}

func TestVaultSelectionScopesTheExplicitBranchByAccount(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	vault := [32]byte{3}
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: vault, DeviceID: "device-a", RecordedAt: 1, AccountDID: "did:plc:one",
	}))
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: vault, DeviceID: "device-b", RecordedAt: 2, AccountDID: "did:plc:two",
	}))

	first, err := coordinator.selectVault(ctx, VaultSelection{Vault: vault, AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, "device-a", first.DeviceID)

	second, err := coordinator.selectVault(ctx, VaultSelection{Vault: vault, AccountDID: "did:plc:two"})
	require.NoError(t, err)
	assert.Equal(t, "device-b", second.DeviceID)

	_, err = coordinator.selectVault(ctx, VaultSelection{Vault: vault})
	require.ErrorIs(t, err, ErrAmbiguousVaultSelection)
}

func TestVaultSelectionFallsBackToLegacyUnscopedSelections(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{4}, DeviceID: "device-a", RecordedAt: 1,
	}))

	selected, err := coordinator.selectVault(ctx, VaultSelection{AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{4}, selected.Vault)

	selected, err = coordinator.selectVault(ctx, VaultSelection{
		Vault: [32]byte{4}, AccountDID: "did:plc:one",
	})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{4}, selected.Vault)
}
