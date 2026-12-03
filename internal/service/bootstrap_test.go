package service

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
)

type bootstrapTestPreflight struct {
	layout publication.KeyLayout
	err    error
	calls  int
}

func (port *bootstrapTestPreflight) Preflight(context.Context, [32]byte) (publication.KeyLayout, error) {
	port.calls++
	if port.layout == "" {
		return publication.KeyLayoutOriginal, port.err
	}
	return port.layout, port.err
}

func TestCoordinatorPreflightVaultRequiresThePreflightPort(t *testing.T) {
	store, _ := openCoordinatorStateWithPaths(t)
	coordinator, err := NewCoordinator(Dependencies{State: store})
	require.NoError(t, err)
	_, preflightErr := coordinator.PreflightVault(context.Background(), [32]byte{0x01})
	require.Error(t, preflightErr)
}

func TestCoordinatorInitializeVaultRecordsTheSelectionAndPublishesNothing(t *testing.T) {
	store, _ := openCoordinatorStateWithPaths(t)
	preflight := &bootstrapTestPreflight{}
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	coordinator, err := NewCoordinator(
		Dependencies{State: store, GenesisPreflight: preflight, Clock: clock},
	)
	require.NoError(t, err)
	layout, preflightErr := coordinator.PreflightVault(context.Background(), [32]byte{0x01})
	require.NoError(t, preflightErr)
	assert.Equal(t, publication.KeyLayoutOriginal, layout)
	result, err := coordinator.InitializeVault(
		context.Background(),
		BootstrapRequest{VaultName: "bootstrap test", DeviceID: "bootstrap-test-root"},
	)
	require.NoError(t, err)
	assert.Equal(t, BootstrapLocalIdentityRecorded, result.Outcome)
	assert.NotEqual(t, [32]byte{}, result.Vault)
	assert.Equal(t, 1, preflight.calls)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, result.Vault, selections[0].Vault)
	assert.Equal(t, "bootstrap-test-root", selections[0].DeviceID)
	assert.Equal(t, time.Unix(1_800_000_000, 0).Unix(), selections[0].RecordedAt)
	selected, err := coordinator.ResolveSelection(context.Background(), VaultSelection{})
	require.NoError(t, err)
	assert.Equal(t, VaultSelection{Vault: result.Vault, DeviceID: "bootstrap-test-root"}, selected)
}

func TestCoordinatorInitializeVaultRefusesAMissingVaultNameOrDeviceID(t *testing.T) {
	for _, request := range []BootstrapRequest{
		{DeviceID: "nameless-root"},
		{VaultName: "device-less"},
	} {
		store, _ := openCoordinatorStateWithPaths(t)
		coordinator, err := NewCoordinator(Dependencies{State: store, GenesisPreflight: &bootstrapTestPreflight{}})
		require.NoError(t, err)
		result, initializeErr := coordinator.InitializeVault(context.Background(), request)
		require.Error(t, initializeErr)
		assert.NotEqual(t, BootstrapLocalIdentityRecorded, result.Outcome)
		selections, err := store.VaultSelections(context.Background())
		require.NoError(t, err)
		assert.Empty(t, selections)
	}
}

func TestCoordinatorInitializeVaultRecordsNothingWhenTheSelectionCannotBeWritten(t *testing.T) {
	store, paths := openCoordinatorStateWithPaths(t)
	coordinator, err := NewCoordinator(Dependencies{State: store, GenesisPreflight: &bootstrapTestPreflight{}})
	require.NoError(t, err)
	interruptVaultSelectionWrites(t, paths)
	result, initializeErr := coordinator.InitializeVault(context.Background(), BootstrapRequest{
		VaultName: "selection test", DeviceID: "selection-test-root",
	})
	require.Error(t, initializeErr)
	assert.Equal(t, BootstrapNotRecorded, result.Outcome)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	assert.Empty(t, selections)
}

func TestNewLocalVaultIDMintsADistinctIdentityPerBootstrap(t *testing.T) {
	first, err := newLocalVaultID("main")
	require.NoError(t, err)
	second, err := newLocalVaultID("main")
	require.NoError(t, err)
	assert.NotEqual(t, first, second, "each bootstrap mints a fresh local vault identity")
	assert.NotEqual(t, [32]byte{}, first)
	assert.NotEqual(t, [32]byte{}, second)
}

func interruptVaultSelectionWrites(t *testing.T, paths platform.Paths) {
	t.Helper()
	database, err := sql.Open(
		"sqlite",
		(&url.URL{Scheme: "file", Path: filepath.Join(paths.AppStateDir(), "state.db")}).String(),
	)
	require.NoError(t, err)
	defer database.Close()
	_, err = database.Exec(
		`CREATE TRIGGER fail_bootstrap_selection BEFORE INSERT ON vault_selections BEGIN SELECT RAISE(FAIL, 'interrupted write'); END`,
	)
	require.NoError(t, err)
}
