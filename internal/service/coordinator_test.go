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
