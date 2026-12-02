package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
)

func testPaths(t *testing.T) platform.Paths {
	t.Helper()
	root := t.TempDir()
	return platform.Paths{
		Home:      filepath.Join(root, "home"),
		StateHome: filepath.Join(root, "state"),
		CacheHome: filepath.Join(root, "cache"),
	}
}

func openTestStore(t *testing.T, paths platform.Paths) *Store {
	t.Helper()
	store, err := Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestFreshOpenPermissionsSchemaAndPragmas(t *testing.T) {
	paths := testPaths(t)
	store := openTestStore(t, paths)
	require.NoError(t, store.PutVaultSelection(context.Background(), VaultSelection{
		Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 123,
	}))

	stateDir := paths.AppStateDir()
	for path, mode := range map[string]os.FileMode{
		stateDir:                                 0o700,
		filepath.Join(stateDir, "state.db"):      0o600,
		filepath.Join(stateDir, "state.db-wal"):  0o600,
		filepath.Join(stateDir, "state.db-shm"):  0o600,
		filepath.Join(stateDir, "state.db.lock"): 0o600,
	} {
		info, err := os.Lstat(path)
		require.NoError(t, err, path)
		assert.Equal(t, mode, info.Mode().Perm(), path)
	}

	version, err := store.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, LatestSchemaVersion, version)

	rows, err := store.conn.QueryContext(
		context.Background(),
		"SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
	)
	require.NoError(t, err)
	tables := map[string]bool{}
	for rows.Next() {
		var table string
		require.NoError(t, rows.Scan(&table))
		tables[table] = true
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, table := range []string{"schema_version", "targets", "apply_journal", "vault_selections"} {
		assert.True(t, tables[table], "missing table %s", table)
	}
	for _, table := range []string{
		"applied_base", "outbound_intent", "conflicts", "checkpoints",
		"transition_attempts", "vault_checkpoints", "retention_declarations",
		"retention_recovery_material", "authenticated_position_evidence",
	} {
		assert.False(t, tables[table], "unexpected table %s", table)
	}

	var journal string
	var synchronous, foreignKeys, busyTimeout int
	require.NoError(t, store.conn.QueryRowContext(context.Background(), "PRAGMA journal_mode").Scan(&journal))
	require.NoError(t, store.conn.QueryRowContext(context.Background(), "PRAGMA synchronous").Scan(&synchronous))
	require.NoError(t, store.conn.QueryRowContext(context.Background(), "PRAGMA foreign_keys").Scan(&foreignKeys))
	require.NoError(t, store.conn.QueryRowContext(context.Background(), "PRAGMA busy_timeout").Scan(&busyTimeout))
	assert.Equal(t, "wal", strings.ToLower(journal))
	assert.Equal(t, 2, synchronous)
	assert.Equal(t, 1, foreignKeys)
	assert.Equal(t, 5000, busyTimeout)
}

func TestVaultSelectionsAreUniqueAndRoundTrip(t *testing.T) {
	store := openTestStore(t, testPaths(t))
	selection := VaultSelection{Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 123}
	require.NoError(t, store.PutVaultSelection(context.Background(), selection))
	require.ErrorIs(t, store.PutVaultSelection(context.Background(), selection), ErrVaultSelectionExists)
	secondDevice := VaultSelection{Vault: selection.Vault, DeviceID: "device-b", RecordedAt: 124}
	require.NoError(t, store.PutVaultSelection(context.Background(), secondDevice))
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []VaultSelection{selection, secondDevice}, selections)
	require.Error(
		t,
		store.PutVaultSelection(context.Background(), VaultSelection{DeviceID: "device-b", RecordedAt: 123}),
	)
	assert.Error(
		t,
		store.PutVaultSelection(
			context.Background(),
			VaultSelection{Vault: [32]byte{2}, DeviceID: "device-c", RecordedAt: -1},
		),
	)
}

func TestVaultSelectionAliasesRoundTripAndStayUniquePerAccount(t *testing.T) {
	store := openTestStore(t, testPaths(t))
	ctx := context.Background()

	aliased := VaultSelection{
		Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 5, Alias: "work", AccountDID: "did:plc:one",
	}
	require.NoError(t, store.PutVaultSelection(ctx, aliased))
	selections, err := store.VaultSelections(ctx)
	require.NoError(t, err)
	assert.Equal(t, []VaultSelection{aliased}, selections)

	otherAccount := VaultSelection{
		Vault: [32]byte{2}, DeviceID: "device-a", RecordedAt: 6, Alias: "work", AccountDID: "did:plc:two",
	}
	require.NoError(t, store.PutVaultSelection(ctx, otherAccount), "another account may reuse the alias")

	duplicate := VaultSelection{
		Vault: [32]byte{3}, DeviceID: "device-b", RecordedAt: 7, Alias: "work", AccountDID: "did:plc:one",
	}
	require.ErrorIs(t, store.PutVaultSelection(ctx, duplicate), ErrVaultSelectionAliasExists)

	unaliased := VaultSelection{Vault: [32]byte{4}, DeviceID: "device-a", RecordedAt: 8, AccountDID: "did:plc:one"}
	require.NoError(t, store.PutVaultSelection(ctx, unaliased))
	anotherUnaliased := VaultSelection{
		Vault: [32]byte{5}, DeviceID: "device-a", RecordedAt: 9, AccountDID: "did:plc:one",
	}
	require.NoError(t, store.PutVaultSelection(ctx, anotherUnaliased), "rows without an alias do not collide")

	selections, err = store.VaultSelections(ctx)
	require.NoError(t, err)
	assert.Len(t, selections, 4)
}

func TestVaultSelectionAliasRequiresALegalAliasAndAnAccount(t *testing.T) {
	store := openTestStore(t, testPaths(t))
	ctx := context.Background()
	for _, testCase := range []struct {
		name      string
		selection VaultSelection
		sentinel  error
	}{
		{name: "scoped alias without an account", selection: VaultSelection{
			Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1, Alias: "work",
		}, sentinel: ErrVaultSelectionAliasUnscoped},
		{name: "uppercase alias", selection: VaultSelection{
			Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1, Alias: "Work", AccountDID: "did:plc:one",
		}},
		{name: "alias with a separator first", selection: VaultSelection{
			Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1, Alias: "-work", AccountDID: "did:plc:one",
		}},
		{name: "alias over the limit", selection: VaultSelection{
			Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1,
			Alias: strings.Repeat("a", publication.MaxAliasBytes+1), AccountDID: "did:plc:one",
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			err := store.PutVaultSelection(ctx, testCase.selection)
			require.Error(t, err)
			if testCase.sentinel != nil {
				require.ErrorIs(t, err, testCase.sentinel)
			}
			selections, readErr := store.VaultSelections(ctx)
			require.NoError(t, readErr)
			assert.Empty(t, selections)
		})
	}
}

func TestVaultSelectionsSurviveRestartAndCacheDeletion(t *testing.T) {
	paths := testPaths(t)
	store := openTestStore(t, paths)
	selection := VaultSelection{Vault: [32]byte{7}, DeviceID: "device-a", RecordedAt: 10}
	require.NoError(t, store.PutVaultSelection(context.Background(), selection))
	require.NoError(t, os.MkdirAll(paths.AppCacheDir(), 0o700))
	require.NoError(t, store.Close())
	require.NoError(t, os.RemoveAll(paths.AppCacheDir()))

	reopened, err := Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	selections, err := reopened.VaultSelections(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []VaultSelection{selection}, selections)
}

func TestVaultSelectionsBoundedRefusesAnOutOfRangeLimit(t *testing.T) {
	store := openTestStore(t, testPaths(t))
	_, err := store.VaultSelectionsBounded(context.Background(), 0)
	require.Error(t, err)
	_, err = store.VaultSelectionsBounded(context.Background(), MaxVaultSelections+1)
	require.Error(t, err)
	require.NoError(t, store.PutVaultSelection(context.Background(), VaultSelection{
		Vault: [32]byte{3}, DeviceID: "device-a", RecordedAt: 1,
	}))
	require.NoError(t, store.PutVaultSelection(context.Background(), VaultSelection{
		Vault: [32]byte{3}, DeviceID: "device-b", RecordedAt: 2,
	}))
	_, err = store.VaultSelectionsBounded(context.Background(), 1)
	require.Error(t, err, "a bounded read refuses to truncate")
}

func TestFailedMigrationIsAtomicAndGoodRetrySucceeds(t *testing.T) {
	paths := testPaths(t)
	store := openTestStore(t, paths)
	require.NoError(t, store.PutVaultSelection(context.Background(), VaultSelection{
		Vault: [32]byte{4}, DeviceID: "device-a", RecordedAt: 10,
	}))
	require.NoError(t, store.Close())
	dbPath := filepath.Join(paths.AppStateDir(), "state.db")
	raw, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: dbPath}).String())
	require.NoError(t, err)
	_, err = raw.Exec(
		"DROP TABLE vault_selections; UPDATE schema_version SET version = 1 WHERE singleton = 1",
	)
	require.NoError(t, err)
	require.NoError(t, raw.Close())

	broken := fstest.MapFS{
		"migrations/0001_initial.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
		"migrations/0002_probe.sql": &fstest.MapFile{
			Data: []byte(
				"CREATE TABLE migration_probe(value TEXT); INSERT INTO migration_probe VALUES ('partial'); INVALID SQL;",
			),
		},
	}
	_, err = openWithMigrations(paths, broken)
	require.Error(t, err)
	prior, err := openWithMigrations(
		paths,
		fstest.MapFS{"migrations/0001_initial.sql": &fstest.MapFile{Data: []byte("SELECT 1;")}},
	)
	require.NoError(t, err)
	version, err := prior.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, 1, version)
	var probe int
	require.NoError(
		t,
		prior.conn.QueryRowContext(
			context.Background(),
			"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='migration_probe'",
		).Scan(&probe),
	)
	assert.Zero(t, probe, "a failed migration must not leave the probe table behind")
	require.NoError(t, prior.Close())

	good := fstest.MapFS{
		"migrations/0001_initial.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
		"migrations/0002_probe.sql":   &fstest.MapFile{Data: []byte("CREATE TABLE migration_probe(value TEXT);")},
	}
	reopened, err := openWithMigrations(paths, good)
	require.NoError(t, err)
	defer reopened.Close()
	version, err = reopened.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, 2, version)
	require.NoError(
		t,
		reopened.conn.QueryRowContext(
			context.Background(),
			"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='migration_probe'",
		).Scan(&probe),
	)
	assert.Equal(t, 1, probe)
}

func TestNewerSchemaIsRefusedWithoutChangingDatabase(t *testing.T) {
	paths := testPaths(t)
	store := openTestStore(t, paths)
	require.NoError(t, store.PutVaultSelection(context.Background(), VaultSelection{
		Vault: [32]byte{5}, DeviceID: "device-a", RecordedAt: 1,
	}))
	require.NoError(t, store.Close())
	dbPath := filepath.Join(paths.AppStateDir(), "state.db")
	dsn := (&url.URL{Scheme: "file", Path: dbPath}).String()
	db, err := sql.Open("sqlite", dsn)
	require.NoError(t, err)
	_, err = db.Exec("UPDATE schema_version SET version = 99 WHERE singleton = 1")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	before, err := os.ReadFile(dbPath)
	require.NoError(t, err)
	beforeDigest := sha256.Sum256(before)

	_, err = Open(paths)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrUnsupportedSchema)
	assert.Contains(t, err.Error(), fmt.Sprintf("supports version %d", LatestSchemaVersion))
	after, err := os.ReadFile(dbPath)
	require.NoError(t, err)
	afterDigest := sha256.Sum256(after)
	assert.Equal(t, hex.EncodeToString(beforeDigest[:]), hex.EncodeToString(afterDigest[:]))
}

func TestExistingDatabaseModeCorrectedAndNonRegularPathRefused(t *testing.T) {
	paths := testPaths(t)
	stateDir := paths.AppStateDir()
	require.NoError(t, os.MkdirAll(stateDir, 0o700))
	dbPath := filepath.Join(stateDir, "state.db")
	require.NoError(t, os.WriteFile(dbPath, nil, 0o644))
	require.NoError(t, os.Chmod(dbPath, 0o644))
	store, err := Open(paths)
	require.NoError(t, err)
	info, err := os.Stat(dbPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	require.NoError(t, store.Close())

	directoryPaths := testPaths(t)
	require.NoError(t, os.MkdirAll(filepath.Join(directoryPaths.AppStateDir(), "state.db"), 0o700))
	_, err = Open(directoryPaths)
	require.Error(t, err)
}

func TestSymlinkedDatabasePathIsRefused(t *testing.T) {
	paths := testPaths(t)
	stateDir := paths.AppStateDir()
	require.NoError(t, os.MkdirAll(stateDir, 0o700))
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.WriteFile(victim, []byte("untouched"), 0o600))
	require.NoError(t, os.Symlink(victim, filepath.Join(stateDir, "state.db")))
	_, err := Open(paths)
	require.Error(t, err)
	data, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(data))
}

func TestNoSecretColumns(t *testing.T) {
	store := openTestStore(t, testPaths(t))
	rows, err := store.conn.QueryContext(
		context.Background(),
		"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
	)
	require.NoError(t, err)
	var tables []string
	for rows.Next() {
		var table string
		require.NoError(t, rows.Scan(&table))
		tables = append(tables, table)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, table := range tables {
		rows, err := store.conn.QueryContext(context.Background(), "PRAGMA table_info('"+table+"')")
		require.NoError(t, err)
		for rows.Next() {
			var cid, notNull, primary int
			var name, kind string
			var defaultValue any
			require.NoError(t, rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary))
			lower := strings.ToLower(name)
			for _, forbidden := range []string{"credential", "token", "password", "secret", "api_key", "access_key", "private_key", "encryption_key"} {
				assert.NotContains(t, lower, forbidden, "%s.%s", table, name)
			}
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
	}
}

func TestCGODisabledOpen(t *testing.T) {
	store := openTestStore(t, testPaths(t))
	version, err := store.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, LatestSchemaVersion, version)
}

func TestStateLockHelperProcess(t *testing.T) {
	stateHome := os.Getenv("DOTTIE_STATE_HELPER_HOME")
	if stateHome == "" {
		return
	}
	paths := platform.Paths{StateHome: stateHome}
	store, err := Open(paths)
	expectLocked := os.Getenv("DOTTIE_STATE_HELPER_EXPECT") == "locked"
	if expectLocked {
		require.ErrorIs(t, err, ErrStateLocked, "expected locked state, got store=%v err=%v", store, err)
		return
	}
	require.NoError(t, err, "expected lock to be available: %v", err)
	require.NoError(t, store.Close())
}

func TestCrossProcessLockAndReacquire(t *testing.T) {
	paths := testPaths(t)
	store := openTestStore(t, paths)
	runLockHelper := func(expected string) {
		t.Helper()
		command := exec.Command(os.Args[0], "-test.run=^TestStateLockHelperProcess$")
		command.Env = append(
			os.Environ(),
			"DOTTIE_STATE_HELPER_HOME="+paths.StateHome,
			"DOTTIE_STATE_HELPER_EXPECT="+expected,
		)
		output, err := command.CombinedOutput()
		require.NoError(t, err, string(output))
	}
	runLockHelper("locked")
	require.NoError(t, store.Close())
	runLockHelper("available")
}

func TestNewerSchemaRefusedBeforeJournalModeChange(t *testing.T) {
	paths := testPaths(t)
	require.NoError(t, os.MkdirAll(paths.AppStateDir(), 0o700))
	dbPath := filepath.Join(paths.AppStateDir(), "state.db")

	raw, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: dbPath}).String())
	require.NoError(t, err)
	_, err = raw.Exec(
		"CREATE TABLE schema_version (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), version INTEGER NOT NULL)",
	)
	require.NoError(t, err)
	_, err = raw.Exec("INSERT INTO schema_version (singleton, version) VALUES (1, 9999)")
	require.NoError(t, err)
	var mode string
	require.NoError(t, raw.QueryRow("PRAGMA journal_mode=delete").Scan(&mode))
	require.Equal(t, "delete", mode)
	require.NoError(t, raw.Close())

	store, err := Open(paths)
	require.ErrorIs(t, err, ErrUnsupportedSchema)
	require.Nil(t, store)

	check, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: dbPath}).String())
	require.NoError(t, err)
	require.NoError(t, check.QueryRow("PRAGMA journal_mode").Scan(&mode))
	require.Equal(t, "delete", mode, "refusing a newer schema must not convert the journal mode")
	require.NoError(t, check.Close())
}
