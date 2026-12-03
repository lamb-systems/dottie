package state

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSchemaFifteenStoreUpgradesInPlaceAndKeepsJournalEvidence(t *testing.T) {
	paths := testPaths(t)
	legacy, err := openWithMigrations(paths, migrationsThrough(t, 15))
	require.NoError(t, err)
	version, err := legacy.SchemaVersion()
	require.NoError(t, err)
	require.Equal(t, 15, version)
	require.NoError(t, legacy.withTx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			context.Background(),
			`INSERT INTO targets(target_id, descriptor_version, source, source_version, logical_base, logical_path, kind, mode, created_at)
VALUES ('target', 1, 'files', 1, 'home', 'prefs', 'directory', 'review', 1)`,
		)
		return err
	}))
	require.NoError(t, legacy.withTx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			context.Background(),
			`INSERT INTO apply_journal(id, operation, state, target_id, source, file_path, schema_id, settings_path, setting_key,
preimage_state, preimage_kind, preimage_mode, preimage_link_target, preimage_value_type, preimage_value_text, preimage_size, preimage_digest,
postimage_state, postimage_kind, postimage_mode, postimage_link_target, postimage_value_type, postimage_value_text, postimage_size, postimage_digest, backup_ref, created_at)
VALUES ('legacy-row', 'replace', 'pending', 'target', 'files', 'prefs.toml', '', '', '',
'present', 'regular', 384, '', '', '', 6, 'sha256:e3ee1ae26160c5ce88ca7c8debfaf9cb69373e76eb47886570cca80ed25036b6',
'present', 'regular', 384, '', '', '', 5, 'sha256:0000000000000000000000000000000000000000000000000000000000000000', 'sha256:legacy-backup', 5)`,
		)
		return err
	}))
	require.NoError(t, legacy.Close())

	upgraded, err := Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, upgraded.Close()) })
	version, err = upgraded.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, LatestSchemaVersion, version)

	var retired int
	require.NoError(t, upgraded.conn.QueryRowContext(
		context.Background(),
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN (
'applied_base', 'outbound_intent', 'conflicts', 'checkpoints', 'transition_attempts', 'vault_checkpoints',
'vault_publication_observations', 'vault_epoch_first_seen', 'retention_declarations', 'retention_recovery_points',
'retention_recovery_material', 'authenticated_position_evidence', 'authenticated_position_history')`,
	).Scan(&retired))
	assert.Zero(t, retired, "the migrations drop every retired table")

	var backup string
	require.NoError(t, upgraded.conn.QueryRowContext(
		context.Background(),
		"SELECT backup_ref FROM apply_journal WHERE id = 'legacy-row'",
	).Scan(&backup))
	assert.Equal(t, "sha256:legacy-backup", backup, "a preimage pointer from an older build stays readable as evidence")
}

func migrationsThrough(t *testing.T, last int) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	names, err := fs.ReadDir(embeddedMigrations, "migrations")
	require.NoError(t, err)
	for _, name := range names {
		var version int
		_, err := fmt.Sscanf(name.Name(), "%04d_", &version)
		require.NoError(t, err)
		if version > last {
			continue
		}
		body, err := fs.ReadFile(embeddedMigrations, "migrations/"+name.Name())
		require.NoError(t, err)
		files["migrations/"+name.Name()] = &fstest.MapFile{Data: body}
	}
	return files
}

func TestVaultSelectionAliasMigrationAppliesToAnOlderStore(t *testing.T) {
	paths := testPaths(t)
	legacy, err := openWithMigrations(paths, migrationsThrough(t, 17))
	require.NoError(t, err)
	version, err := legacy.SchemaVersion()
	require.NoError(t, err)
	require.Equal(t, 17, version)
	require.NoError(t, legacy.withTx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			context.Background(),
			"INSERT INTO vault_selections(vault, device_id, recorded_at) VALUES (?, ?, ?)",
			bytes.Repeat([]byte{3}, 32),
			"legacy-device",
			11,
		)
		return err
	}))
	require.NoError(t, legacy.Close())

	upgraded, err := Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, upgraded.Close()) })
	version, err = upgraded.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, LatestSchemaVersion, version)

	selections, err := upgraded.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, "legacy-device", selections[0].DeviceID)
	assert.Equal(t, int64(11), selections[0].RecordedAt)
	assert.Empty(t, selections[0].Alias)
	assert.Empty(t, selections[0].AccountDID)

	require.NoError(t, upgraded.PutVaultSelection(context.Background(), VaultSelection{
		Vault: [32]byte{9}, DeviceID: "device-a", RecordedAt: 12, Alias: "work", AccountDID: "did:plc:one",
	}))
	selections, err = upgraded.VaultSelections(context.Background())
	require.NoError(t, err)
	assert.Len(t, selections, 2)
}
