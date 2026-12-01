package state

import (
	"context"
	"fmt"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSchemaFifteenStoreUpgradesInPlaceAndKeepsJournalPreimage(t *testing.T) {
	paths := testPaths(t)
	legacy, err := openWithMigrations(paths, migrationsThrough(t, 15))
	require.NoError(t, err)
	version, err := legacy.SchemaVersion()
	require.NoError(t, err)
	require.Equal(t, 15, version)
	require.NoError(t, legacy.PutTarget(context.Background(), testDescriptor()))
	_, err = legacy.AppendJournal(context.Background(), JournalEntry{
		ID: "legacy-row", Operation: "replace", State: "pending", Stage: JournalStagePending,
		Identity:  fileIdentity("kept.toml"),
		Preimage:  NewFingerprint("present", "regular", 0o600, "", "", "", []byte("before")),
		Postimage: NewFingerprint("present", "regular", 0o600, "", "", "", []byte("after")),
		CreatedAt: 5,
	}, []byte("before"))
	require.NoError(t, err)
	require.NoError(t, legacy.Close())

	upgraded, err := Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, upgraded.Close()) })
	version, err = upgraded.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, LatestSchemaVersion, version)
	entries, err := upgraded.JournalEntries(context.Background(), "target")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "legacy-row", entries[0].ID)
	payload, err := upgraded.Payload(entries[0].BackupRef)
	require.NoError(t, err)
	assert.Equal(t, []byte("before"), payload)
	var retired int
	require.NoError(t, upgraded.conn.QueryRowContext(
		context.Background(),
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN (
'transition_attempts', 'vault_checkpoints', 'vault_publication_observations', 'vault_epoch_first_seen',
'retention_declarations', 'retention_recovery_points', 'retention_recovery_material',
'authenticated_position_evidence', 'authenticated_position_history', 'checkpoints')`,
	).Scan(&retired))
	assert.Zero(t, retired, "migration 0016 drops every retired v1 table")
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
