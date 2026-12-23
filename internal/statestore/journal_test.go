package statestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
)

const journalTestDirectory = "/home/synthetic/config"

func newJournal(t *testing.T) (*Journal, string) {
	t.Helper()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	journal, err := OpenJournal(directory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = journal.Close() })
	return journal, directory
}

func journalTestVault() [32]byte {
	var vault [32]byte
	vault[0] = 1
	return vault
}

func journalTestIntent(preimage, postimage []byte, seenFloorRevision uint64) JournalIntent {
	intent := JournalIntent{
		Vault:             journalTestVault(),
		Operation:         "apply",
		DestinationDir:    journalTestDirectory,
		DestinationPath:   "init.lua",
		Anchor:            journalTestAnchor(),
		Postimage:         ObservedJournalFile(postimage),
		SeenFloorRevision: seenFloorRevision,
	}
	if preimage != nil {
		observed := ObservedJournalFile(preimage)
		intent.Preimage = &observed
		intent.PreimageBytes = append([]byte(nil), preimage...)
	}
	return intent
}

func journalTestAnchor() JournalAnchor {
	return JournalAnchor{Path: journalTestDirectory, Device: 42, Inode: 7}
}

func journalTestDeleteIntent(preimage []byte, seenFloorRevision uint64) JournalIntent {
	intent := journalTestIntent(preimage, nil, seenFloorRevision)
	intent.Operation = "delete"
	intent.Postimage = ObservedFile{}
	return intent
}

func journalStoredPostimage(t *testing.T, journal *Journal, entry int64) (any, any) {
	t.Helper()
	var digestValue, sizeValue any
	require.NoError(
		t,
		journal.db.QueryRowContext(context.Background(), "SELECT postimage_digest,postimage_size FROM journal WHERE entry=?", entry).
			Scan(&digestValue, &sizeValue),
	)
	return digestValue, sizeValue
}

func requireJournalError(t *testing.T, err error, class error, stage Stage, reason Reason) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, class)
	var stateError *Error
	require.ErrorAs(t, err, &stateError)
	assert.Equal(t, stage, stateError.Stage())
	assert.Equal(t, reason, stateError.Reason())
}

func journalStoredState(t *testing.T, journal *Journal, entry int64) (JournalState, JournalStage) {
	t.Helper()
	var stateValue, stageValue any
	require.NoError(
		t,
		journal.db.QueryRowContext(context.Background(), "SELECT state,stage FROM journal WHERE entry=?", entry).
			Scan(&stateValue, &stageValue),
	)
	state, stateOK := rawText(stateValue)
	require.True(t, stateOK)
	stage, stageOK := rawText(stageValue)
	require.True(t, stageOK)
	return JournalState(state), JournalStage(stage)
}

func journalStoredCount(t *testing.T, journal *Journal, table string) int64 {
	t.Helper()
	var value any
	require.NoError(t, journal.db.QueryRowContext(context.Background(), "SELECT count(*) FROM "+table).Scan(&value))
	count, ok := rawInt64(value)
	require.True(t, ok)
	return count
}

func TestJournalOpenRefusesUnsafeForeignAndFutureStores(t *testing.T) {
	ctx := context.Background()

	relative, err := OpenJournal("relative/path")
	requireJournalError(t, err, ErrInvalid, StageJournalOpen, ReasonBinding)
	assert.Nil(t, relative)

	if _, err := OpenJournal(filepath.Join(t.TempDir(), "absent")); err != nil {
		requireJournalError(t, err, ErrInvalid, StageJournalOpen, ReasonBinding)
	} else {
		require.Fail(t, "an absent directory must be refused")
	}

	openDirectory := t.TempDir()
	require.NoError(t, os.Chmod(openDirectory, 0o755))
	if _, err := OpenJournal(openDirectory); err != nil {
		requireJournalError(t, err, ErrInvalid, StageJournalOpen, ReasonBinding)
	} else {
		require.Fail(t, "a group-readable directory must be refused")
	}

	journal, directory := newJournal(t)
	databasePath := filepath.Join(directory, journalDatabaseName)
	_, err = journal.BeginJournal(ctx, journalTestIntent(nil, []byte("postimage"), 0))
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	require.NoError(t, os.Chmod(databasePath, 0o644))
	_, err = OpenJournal(directory)
	requireJournalError(t, err, ErrInvalid, StageJournalOpen, ReasonBinding)
	info, statErr := os.Stat(databasePath)
	require.NoError(t, statErr)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	require.NoError(t, os.Chmod(databasePath, 0o600))

	linkedPath := filepath.Join(directory, "journal.link")
	require.NoError(t, os.Link(databasePath, linkedPath))
	_, err = OpenJournal(directory)
	requireJournalError(t, err, ErrInvalid, StageJournalOpen, ReasonBinding)
	require.NoError(t, os.Remove(linkedPath))

	require.NoError(t, os.Remove(databasePath))
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "target"), databasePath))
	_, err = OpenJournal(directory)
	requireJournalError(t, err, ErrInvalid, StageJournalOpen, ReasonBinding)
	require.NoError(t, os.Remove(databasePath))

	require.NoError(t, os.WriteFile(databasePath, []byte("not a database at all"), 0o600))
	_, err = OpenJournal(directory)
	require.ErrorIs(t, err, ErrStorage)
	requireJournalError(t, err, ErrStorage, StageJournalOpen, ReasonIO)
	require.EqualError(t, err, "publication state: storage/journal_open/io")
	require.NoError(t, os.Remove(databasePath))

	foreignDirectory := t.TempDir()
	require.NoError(t, os.Chmod(foreignDirectory, 0o700))
	foreignPath := filepath.Join(foreignDirectory, journalDatabaseName)
	require.NoError(t, os.WriteFile(foreignPath, nil, 0o600))
	foreign, err := sql.Open("sqlite", dbDSN(foreignPath, false))
	require.NoError(t, err)
	_, err = foreign.ExecContext(ctx, "CREATE TABLE unrelated (id INTEGER PRIMARY KEY NOT NULL)")
	require.NoError(t, err)
	require.NoError(t, foreign.Close())
	_, err = OpenJournal(foreignDirectory)
	requireJournalError(t, err, ErrSchema, StageJournalOpen, ReasonSchema)

	futureDirectory := t.TempDir()
	require.NoError(t, os.Chmod(futureDirectory, 0o700))
	future, err := OpenJournal(futureDirectory)
	require.NoError(t, err)
	require.NoError(t, future.Close())
	futurePath := filepath.Join(futureDirectory, journalDatabaseName)
	rewrite, err := sql.Open("sqlite", dbDSN(futurePath, false))
	require.NoError(t, err)
	_, err = rewrite.ExecContext(ctx, "PRAGMA user_version=4")
	require.NoError(t, err)
	require.NoError(t, rewrite.Close())
	_, err = OpenJournal(futureDirectory)
	requireJournalError(t, err, ErrSchema, StageJournalOpen, ReasonSchema)
	info, statErr = os.Stat(futurePath)
	require.NoError(t, statErr)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	oldDirectory := t.TempDir()
	require.NoError(t, os.Chmod(oldDirectory, 0o700))
	previous, err := OpenJournal(oldDirectory)
	require.NoError(t, err)
	require.NoError(t, previous.Close())
	oldPath := filepath.Join(oldDirectory, journalDatabaseName)
	rewrite, err = sql.Open("sqlite", dbDSN(oldPath, false))
	require.NoError(t, err)
	_, err = rewrite.ExecContext(ctx, "PRAGMA user_version=1")
	require.NoError(t, err)
	require.NoError(t, rewrite.Close())
	_, err = OpenJournal(oldDirectory)
	requireJournalError(
		t, err, ErrSchema, StageJournalOpen, ReasonSchema,
	)

	held, heldDirectory := newJournal(t)
	_, err = OpenJournal(heldDirectory)
	requireJournalError(t, err, ErrLocked, StageJournalOpen, ReasonLocked)
	require.NoError(t, held.Close())
	reopened, err := OpenJournal(heldDirectory)
	require.NoError(t, err)
	assert.Equal(t, heldDirectory, reopened.directory)
	require.NoError(t, reopened.Close())
}

func TestJournalSchemaAndFileModes(t *testing.T) {
	ctx := context.Background()
	journal, directory := newJournal(t)
	_, err := journal.BeginJournal(ctx, journalTestIntent(nil, []byte("postimage"), 0))
	require.NoError(t, err)

	var applicationIDValue, versionValue any
	require.NoError(t, journal.db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&applicationIDValue))
	require.NoError(t, journal.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&versionValue))
	application, applicationOK := rawInt64(applicationIDValue)
	require.True(t, applicationOK)
	version, versionOK := rawInt64(versionValue)
	require.True(t, versionOK)
	assert.Equal(t, int64(journalApplicationID), application)
	assert.Equal(t, int64(3), version)

	objects, err := queryJournalObjects(ctx, journal)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"backups": "table", "journal": "table", "journal_live": "index",
		"settings_journal": "table", "settings_journal_live": "index",
	}, objects)

	for name, mode := range map[string]os.FileMode{journalDatabaseName: 0o600, journalLockName: 0o600} {
		info, statErr := os.Lstat(filepath.Join(directory, name))
		require.NoError(t, statErr)
		assert.Equal(t, mode, info.Mode().Perm(), name)
		assert.True(t, info.Mode().IsRegular(), name)
	}
	for _, name := range []string{journalWalName, journalShmName} {
		info, statErr := os.Lstat(filepath.Join(directory, name))
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func queryJournalObjects(ctx context.Context, journal *Journal) (map[string]string, error) {
	rows, err := journal.db.QueryContext(ctx, "SELECT name,type FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	objects := map[string]string{}
	for rows.Next() {
		var name, kind string
		if err := rows.Scan(&name, &kind); err != nil {
			return nil, err
		}
		objects[name] = kind
	}
	return objects, rows.Err()
}

func TestJournalTransitionsAcceptOnlyExactEdges(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	preimage := []byte("preimage")
	postimage := []byte("postimage")

	entry, err := journal.BeginJournal(ctx, journalTestIntent(preimage, postimage, 2))
	require.NoError(t, err)
	state, stage := journalStoredState(t, journal, entry.Entry)
	assert.Equal(t, JournalStatePending, state)
	assert.Equal(t, JournalStageApplyPending, stage)

	requireJournalError(
		t,
		journal.CompleteJournal(ctx, entry, ObservedJournalFile([]byte("neither"))),
		ErrInvalid,
		StageJournal,
		ReasonJournalObservation,
	)
	state, stage = journalStoredState(t, journal, entry.Entry)
	assert.Equal(t, JournalStatePending, state)
	assert.Equal(t, JournalStageApplyPending, stage)

	require.NoError(t, journal.CompleteJournal(ctx, entry, ObservedJournalFile(postimage)))
	state, stage = journalStoredState(t, journal, entry.Entry)
	assert.Equal(t, JournalStateApplied, state)
	assert.Equal(t, JournalStageApplyComplete, stage)

	requireJournalError(
		t,
		journal.CompleteJournal(ctx, entry, ObservedJournalFile(postimage)),
		ErrInvalid,
		StageJournal,
		ReasonTransition,
	)
	requireJournalError(t, journal.MarkIndeterminate(ctx, entry), ErrInvalid, StageJournal, ReasonTransition)

	missing := entry
	missing.Entry = 4242
	requireJournalError(
		t,
		journal.CompleteJournal(ctx, missing, ObservedJournalFile(postimage)),
		ErrInvalid,
		StageJournal,
		ReasonJournalEntry,
	)
	requireJournalError(t, journal.MarkIndeterminate(ctx, missing), ErrInvalid, StageJournal, ReasonTransition)

	requireJournalError(
		t,
		journal.CompleteJournal(ctx, entry, ObservedFile{Digest: sha256.Sum256(postimage)}),
		ErrInvalid,
		StageJournal,
		ReasonJournalObservation,
	)
	requireJournalError(
		t,
		journal.CompleteJournal(ctx, entry, ObservedFile{Present: true}),
		ErrInvalid,
		StageJournal,
		ReasonJournalObservation,
	)

	absent, err := journal.BeginJournal(ctx, journalTestIntent(nil, postimage, 2))
	require.NoError(t, err)
	require.NoError(t, journal.CompleteJournal(ctx, absent, ObservedJournalFile(postimage)))
}

func TestJournalAdmissionBlocksLiveAndFutureRows(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	require.NoError(t, journal.CheckAdmission(ctx, 0))

	first, err := journal.BeginJournal(ctx, journalTestIntent([]byte("preimage"), []byte("postimage"), 5))
	require.NoError(t, err)
	second, err := journal.BeginJournal(ctx, journalTestIntent(nil, []byte("created"), 5))
	require.NoError(t, err)

	err = journal.CheckAdmission(ctx, 100)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrContinuity)
	var blocked *JournalBlockedError
	require.ErrorAs(t, err, &blocked)
	assert.Equal(t, first.Entry, blocked.Entry)
	assert.Equal(t, JournalStatePending, blocked.State)
	assert.Equal(t, JournalStageApplyPending, blocked.Stage)
	assert.Equal(t, uint64(100), blocked.FloorRevision)

	require.NoError(t, journal.CompleteJournal(ctx, first, ObservedJournalFile([]byte("postimage"))))
	require.NoError(t, journal.CompleteJournal(ctx, second, ObservedJournalFile([]byte("created"))))

	require.NoError(t, journal.CheckAdmission(ctx, 5))
	requireJournalError(t, journal.CheckAdmission(ctx, 4), ErrContinuity, StageJournal, ReasonJournalBlocked)
	require.ErrorIs(t, journal.CheckAdmission(ctx, 4), ErrContinuity)
	blocked = nil
	err = journal.CheckAdmission(ctx, 4)
	require.ErrorAs(t, err, &blocked)
	assert.Equal(t, first.Entry, blocked.Entry)
	assert.Equal(t, JournalStateApplied, blocked.State)
	assert.Equal(t, JournalStageApplyComplete, blocked.Stage)
	assert.Equal(t, uint64(5), blocked.SeenFloorRevision)
	assert.Equal(t, uint64(4), blocked.FloorRevision)
	require.NoError(t, journal.CheckAdmission(ctx, 1000))

	blocking, err := journal.BeginJournal(ctx, journalTestIntent(nil, []byte("created"), 0))
	require.NoError(t, err)
	err = journal.CheckAdmission(ctx, 1000)
	blocked = nil
	require.ErrorAs(t, err, &blocked)
	assert.Equal(t, blocking.Entry, blocked.Entry)

	failed, err := journal.BeginJournal(ctx, journalTestIntent([]byte("preimage"), []byte("postimage"), 6))
	require.NoError(t, err)
	require.NoError(t, journal.MarkIndeterminate(ctx, failed))
	requireJournalError(t, journal.CheckAdmission(ctx, 1000), ErrContinuity, StageJournal, ReasonJournalBlocked)
}

func TestJournalDeleteIntentBeginsWithoutAPostimage(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	preimage := []byte("preimage")

	entry, err := journal.BeginJournal(ctx, journalTestDeleteIntent(preimage, 4))
	require.NoError(t, err)
	assert.False(t, entry.Postimage.Present)
	assert.Equal(t, uint64(0), entry.Postimage.Size)
	require.NotNil(t, entry.Preimage)
	assert.Equal(t, journalTestVault(), entry.Vault)
	state, stage := journalStoredState(t, journal, entry.Entry)
	assert.Equal(t, JournalStatePending, state)
	assert.Equal(t, JournalStageApplyPending, stage)
	digestValue, sizeValue := journalStoredPostimage(t, journal, entry.Entry)
	assert.Nil(t, digestValue)
	assert.Nil(t, sizeValue)
	require.NotNil(t, entry.BackupDigest)
	retained, err := journal.BackupBytes(ctx, *entry.BackupDigest)
	require.NoError(t, err)
	assert.Equal(t, preimage, retained)
}

func postimageModeArg(digest any) any {
	if digest == nil {
		return nil
	}
	return int64(0)
}

func TestJournalModeOnlyChangeResolvesByImageMode(t *testing.T) {
	postimage := ObservedJournalFile([]byte("same"))
	postimage.Mode = 0o600
	preimage := ObservedJournalFile([]byte("same"))
	preimage.Mode = 0o644
	intent := journalTestIntent([]byte("same"), []byte("same"), 4)
	intent.Preimage = &preimage
	intent.PreimageBytes = []byte("same")
	intent.Postimage = postimage

	t.Run("postimage mode applied", func(t *testing.T) {
		journal, _ := newJournal(t)
		entry, err := journal.BeginJournal(context.Background(), intent)
		require.NoError(t, err)
		resolutions, err := journal.ResolveInterrupted(context.Background(), func(JournalEntry) (ObservedFile, error) {
			return postimage, nil
		})
		require.NoError(t, err)
		require.Len(t, resolutions, 1)
		assert.Equal(t, JournalResolution{Entry: entry.Entry, Outcome: JournalOutcomeApplied}, resolutions[0])
	})

	t.Run("preimage mode failed", func(t *testing.T) {
		journal, _ := newJournal(t)
		entry, err := journal.BeginJournal(context.Background(), intent)
		require.NoError(t, err)
		resolutions, err := journal.ResolveInterrupted(context.Background(), func(JournalEntry) (ObservedFile, error) {
			return preimage, nil
		})
		require.NoError(t, err)
		require.Len(t, resolutions, 1)
		assert.Equal(t, JournalResolution{Entry: entry.Entry, Outcome: JournalOutcomeFailed}, resolutions[0])
	})
}

func TestJournalDeleteCompletionRequiresObservedAbsence(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	preimage := []byte("preimage")

	applied, err := journal.BeginJournal(ctx, journalTestDeleteIntent(preimage, 4))
	require.NoError(t, err)
	requireJournalError(
		t,
		journal.CompleteJournal(ctx, applied, ObservedJournalFile(preimage)),
		ErrInvalid,
		StageJournal,
		ReasonJournalObservation,
	)
	state, stage := journalStoredState(t, journal, applied.Entry)
	assert.Equal(t, JournalStatePending, state)
	assert.Equal(t, JournalStageApplyPending, stage)

	require.NoError(t, journal.CompleteJournal(ctx, applied, ObservedFile{}))
	state, stage = journalStoredState(t, journal, applied.Entry)
	assert.Equal(t, JournalStateApplied, state)
	assert.Equal(t, JournalStageApplyComplete, stage)
	requireJournalError(
		t,
		journal.CompleteJournal(ctx, applied, ObservedFile{}),
		ErrInvalid,
		StageJournal,
		ReasonTransition,
	)

	resolved, err := journal.BeginJournal(ctx, journalTestDeleteIntent(preimage, 4))
	require.NoError(t, err)
	resolutions, err := journal.ResolveInterrupted(
		ctx,
		func(JournalEntry) (ObservedFile, error) { return ObservedFile{}, nil },
	)
	require.NoError(t, err)
	require.Len(t, resolutions, 1)
	assert.Equal(t, JournalResolution{Entry: resolved.Entry, Outcome: JournalOutcomeApplied}, resolutions[0])
	state, stage = journalStoredState(t, journal, resolved.Entry)
	assert.Equal(t, JournalStateApplied, state)
	assert.Equal(t, JournalStageApplyComplete, stage)
}

func TestJournalDeleteResolutionLeavesUndecidableRowsIndeterminate(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	preimage := []byte("preimage")

	entry, err := journal.BeginJournal(ctx, journalTestDeleteIntent(preimage, 4))
	require.NoError(t, err)
	resolutions, err := journal.ResolveInterrupted(ctx, func(JournalEntry) (ObservedFile, error) {
		return ObservedJournalFile([]byte("user edit")), nil
	})
	require.NoError(t, err)
	require.Len(t, resolutions, 1)
	assert.Equal(t, JournalOutcomeIndeterminate, resolutions[0].Outcome)
	state, stage := journalStoredState(t, journal, entry.Entry)
	assert.Equal(t, JournalStateIndeterminate, state)
	assert.Equal(t, JournalStageIndeterminate, stage)

	var blocked *JournalBlockedError
	err = journal.CheckAdmission(ctx, 100)
	require.ErrorAs(t, err, &blocked)
	assert.Equal(t, entry.Entry, blocked.Entry)
	assert.Equal(t, JournalStateIndeterminate, blocked.State)

	resolutions, err = journal.ResolveInterrupted(
		ctx,
		func(JournalEntry) (ObservedFile, error) { return ObservedFile{}, nil },
	)
	require.NoError(t, err)
	require.Len(t, resolutions, 1)
	assert.Equal(t, JournalOutcomeApplied, resolutions[0].Outcome)
	state, stage = journalStoredState(t, journal, entry.Entry)
	assert.Equal(t, JournalStateApplied, state)
	assert.Equal(t, JournalStageApplyComplete, stage)
}

func TestJournalEntryBoundRefusesBeforeWriting(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	tx, err := journal.db.TestConn().BeginTx(ctx, nil)
	require.NoError(t, err)
	statement, err := tx.PrepareContext(
		ctx,
		"INSERT INTO journal(entry,vault,operation,stage,state,destination_dir,destination_path,anchor_path,anchor_device,anchor_inode,preimage_digest,preimage_size,preimage_mode,postimage_digest,postimage_size,postimage_mode,backup_digest,seen_floor_revision,created,updated) VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
	)
	require.NoError(t, err)
	vault := journalTestVault()
	digest := sha256.Sum256([]byte("postimage"))
	for range journalMaxEntries {
		_, err = statement.ExecContext(
			ctx,
			vault[:],
			"apply",
			string(JournalStageApplyPending),
			string(JournalStatePending),
			[]byte(journalTestDirectory),
			"file.lua",
			[]byte(journalTestDirectory),
			42,
			7,
			nil,
			nil,
			nil,
			digest[:],
			8,
			int64(0),
			nil,
			0,
			1,
			1,
		)
		require.NoError(t, err)
	}
	require.NoError(t, statement.Close())
	require.NoError(t, tx.Commit())
	require.Equal(t, int64(journalMaxEntries), journalStoredCount(t, journal, "journal"))

	_, err = journal.BeginJournal(ctx, journalTestIntent([]byte("preimage"), []byte("postimage"), 1))
	requireJournalError(t, err, ErrLimit, StageJournal, ReasonCapacity)
	assert.Equal(t, int64(journalMaxEntries), journalStoredCount(t, journal, "journal"))
	assert.Equal(t, int64(0), journalStoredCount(t, journal, "backups"))
}

func TestJournalBeginRefusesReusingCorruptBackup(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	preimage := []byte("original file bytes\n")
	digest := sha256.Sum256(preimage)
	entry, err := journal.BeginJournal(ctx, journalTestIntent(preimage, []byte("replacement"), 4))
	require.NoError(t, err)
	require.Equal(t, digest, *entry.BackupDigest)

	var sizeValue, dataValue any
	truncated := preimage[:len(preimage)-4]
	_, err = journal.db.ExecContext(ctx, "UPDATE backups SET data=? WHERE digest=?", truncated, digest[:])
	require.NoError(t, err)
	_, err = journal.BeginJournal(ctx, journalTestIntent(preimage, []byte("second replacement"), 4))
	requireJournalError(t, err, ErrSchema, StageJournal, ReasonCorrupt)
	assert.Equal(t, int64(1), journalStoredCount(t, journal, "journal"))
	assert.Equal(t, int64(1), journalStoredCount(t, journal, "backups"))
	require.NoError(
		t,
		journal.db.QueryRowContext(ctx, "SELECT size,data FROM backups WHERE digest=?", digest[:]).
			Scan(&sizeValue, &dataValue),
	)
	assert.Equal(t, int64(len(preimage)), sizeValue)
	assert.Equal(t, truncated, dataValue)

	corrupt := append([]byte(nil), preimage...)
	corrupt[0] ^= 0xff
	_, err = journal.db.ExecContext(ctx, "UPDATE backups SET data=? WHERE digest=?", corrupt, digest[:])
	require.NoError(t, err)
	_, err = journal.BeginJournal(ctx, journalTestIntent(preimage, []byte("third replacement"), 4))
	requireJournalError(t, err, ErrSchema, StageJournal, ReasonCorrupt)
	assert.Equal(t, int64(1), journalStoredCount(t, journal, "journal"))
	require.NoError(
		t,
		journal.db.QueryRowContext(ctx, "SELECT size,data FROM backups WHERE digest=?", digest[:]).
			Scan(&sizeValue, &dataValue),
	)
	assert.Equal(t, int64(len(preimage)), sizeValue)
	assert.Equal(t, corrupt, dataValue)
}

func TestJournalBackupReuseAcceptsVerifiedBytes(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	preimage := []byte("original file bytes\n")
	first, err := journal.BeginJournal(ctx, journalTestIntent(preimage, []byte("replacement"), 4))
	require.NoError(t, err)
	second, err := journal.BeginJournal(ctx, journalTestIntent(preimage, []byte("second replacement"), 4))
	require.NoError(t, err)
	require.NotNil(t, second.BackupDigest)
	assert.Equal(t, *first.BackupDigest, *second.BackupDigest)
	assert.Equal(t, int64(1), journalStoredCount(t, journal, "backups"))
	retained, err := journal.BackupBytes(ctx, *second.BackupDigest)
	require.NoError(t, err)
	assert.Equal(t, preimage, retained)
}

func journalInsertRawEntry(
	t *testing.T,
	ctx context.Context,
	journal *Journal,
	postimageDigest, postimageSize any,
) int64 {
	t.Helper()
	vault := journalTestVault()
	result, err := journal.db.ExecContext(
		ctx,
		"INSERT INTO journal(entry,vault,operation,stage,state,destination_dir,destination_path,anchor_path,anchor_device,anchor_inode,preimage_digest,preimage_size,preimage_mode,postimage_digest,postimage_size,postimage_mode,backup_digest,seen_floor_revision,created,updated) VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		vault[:],
		"apply",
		string(JournalStageApplyPending),
		string(JournalStatePending),
		[]byte(journalTestDirectory),
		"init.lua",
		[]byte(journalTestDirectory),
		42,
		7,
		nil,
		nil,
		nil,
		postimageDigest,
		postimageSize,
		postimageModeArg(postimageDigest),
		nil,
		0,
		1,
		1,
	)
	require.NoError(t, err)
	id, err := result.LastInsertId()
	require.NoError(t, err)
	return id
}

func journalReadRawEntry(journal *Journal, entry int64) (JournalEntry, error) {
	var read JournalEntry
	err := journal.withTx(context.Background(), StageJournal, func(tx *sql.Tx) error {
		var readErr error
		read, readErr = readJournalEntry(context.Background(), tx, entry)
		return readErr
	})
	return read, err
}

func TestJournalEntryScanRequiresNullForAbsence(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	empty := sha256.Sum256(nil)

	_, err := journalReadRawEntry(journal, journalInsertRawEntry(t, ctx, journal, []byte{}, nil))
	requireJournalError(t, err, ErrSchema, StageJournal, ReasonCorrupt)

	present := journalInsertRawEntry(t, ctx, journal, empty[:], int64(0))
	read, err := journalReadRawEntry(journal, present)
	require.NoError(t, err)
	assert.True(t, read.Postimage.Present)
	assert.Equal(t, empty, read.Postimage.Digest)
	assert.Equal(t, uint64(0), read.Postimage.Size)

	_, err = journalReadRawEntry(journal, journalInsertRawEntry(t, ctx, journal, empty[:], nil))
	requireJournalError(t, err, ErrSchema, StageJournal, ReasonCorrupt)

	_, err = journalReadRawEntry(journal, journalInsertRawEntry(t, ctx, journal, empty[:31], int64(0)))
	requireJournalError(t, err, ErrSchema, StageJournal, ReasonCorrupt)

	orphanSize := journalInsertRawEntry(t, ctx, journal, nil, int64(0))
	_, err = journalReadRawEntry(journal, orphanSize)
	requireJournalError(t, err, ErrSchema, StageJournal, ReasonCorrupt)
}

func TestJournalPersistsAnchorIdentity(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	entry, err := journal.BeginJournal(ctx, journalTestIntent([]byte("preimage"), []byte("postimage"), 3))
	require.NoError(t, err)
	assert.Equal(t, journalTestAnchor(), entry.Anchor)

	var pathValue, deviceValue, inodeValue any
	require.NoError(
		t,
		journal.db.QueryRowContext(ctx, "SELECT anchor_path,anchor_device,anchor_inode FROM journal WHERE entry=?", entry.Entry).
			Scan(&pathValue, &deviceValue, &inodeValue),
	)
	assert.Equal(t, []byte(journalTestDirectory), pathValue)
	assert.Equal(t, int64(42), deviceValue)
	assert.Equal(t, int64(7), inodeValue)

	missing := journalTestIntent([]byte("preimage"), []byte("postimage"), 3)
	missing.Anchor = JournalAnchor{}
	_, err = journal.BeginJournal(ctx, missing)
	requireJournalError(t, err, ErrInvalid, StageJournal, ReasonBinding)

	noInode := journalTestIntent([]byte("preimage"), []byte("postimage"), 3)
	noInode.Anchor.Inode = 0
	_, err = journal.BeginJournal(ctx, noInode)
	requireJournalError(t, err, ErrInvalid, StageJournal, ReasonBinding)

	relative := journalTestIntent([]byte("preimage"), []byte("postimage"), 3)
	relative.Anchor.Path = "relative/anchor"
	_, err = journal.BeginJournal(ctx, relative)
	requireJournalError(t, err, ErrInvalid, StageJournal, ReasonBinding)
	assert.Equal(t, int64(1), journalStoredCount(t, journal, "journal"))
}

func TestJournalResolveInterruptedGivesTheObserverTheRecordedAnchor(t *testing.T) {
	ctx := context.Background()
	journal, _ := newJournal(t)
	entry, err := journal.BeginJournal(ctx, journalTestDeleteIntent([]byte("preimage"), 4))
	require.NoError(t, err)

	seen := make([]JournalAnchor, 0, 1)
	resolutions, err := journal.ResolveInterrupted(ctx, func(row JournalEntry) (ObservedFile, error) {
		seen = append(seen, row.Anchor)
		return ObservedFile{}, errors.New("anchor unavailable")
	})
	require.NoError(t, err)
	require.Len(t, seen, 1)
	assert.Equal(t, journalTestAnchor(), seen[0])
	require.Len(t, resolutions, 1)
	assert.Equal(t, JournalResolution{Entry: entry.Entry, Outcome: JournalOutcomeUnobserved}, resolutions[0])
	state, stage := journalStoredState(t, journal, entry.Entry)
	assert.Equal(t, JournalStatePending, state)
	assert.Equal(t, JournalStageApplyPending, stage)
	requireJournalError(t, journal.CheckAdmission(ctx, 100), ErrContinuity, StageJournal, ReasonJournalBlocked)
}

func TestJournalApplyLeaseIsExclusiveAndRefusesImmediately(t *testing.T) {
	ctx := context.Background()
	journal, directory := newJournal(t)
	lease, err := journal.AcquireApplyLease(ctx)
	require.NoError(t, err)
	info, err := os.Lstat(filepath.Join(directory, journalLeaseName))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	_, err = journal.AcquireApplyLease(ctx)
	requireJournalError(t, err, ErrLocked, StageJournal, ReasonLocked)

	require.NoError(t, lease.Close())
	require.NoError(t, lease.Close())
	reacquired, err := journal.AcquireApplyLease(ctx)
	require.NoError(t, err)

	canceledContext, cancel := context.WithCancel(ctx)
	cancel()
	_, err = journal.AcquireApplyLease(canceledContext)
	requireJournalError(t, err, ErrStorage, StageJournal, ReasonCanceled)
	require.NoError(t, reacquired.Close())

	require.NoError(t, journal.Close())
	_, err = journal.AcquireApplyLease(ctx)
	requireJournalError(t, err, ErrClosed, StageJournal, ReasonClosed)
}

func legacyJournalDirectory(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "publicationstate", "testdata", "journals-v2", "schema2-pending.db"))
	require.NoError(t, err)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(directory, journalDatabaseName), raw, 0o600))
	return directory
}

func TestOpenJournalRefusesAFrozenV2JournalAsRebuildRequired(t *testing.T) {
	directory := legacyJournalDirectory(t)
	path := filepath.Join(directory, journalDatabaseName)
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	_, err = OpenJournal(directory)
	requireJournalError(t, err, ErrSchema, StageJournalOpen, ReasonRebuildRequired)

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the refused legacy journal was modified")
}

func TestALoweredUserVersionIsNotALegacyJournal(t *testing.T) {
	journal, directory := newJournal(t)
	require.NoError(t, journal.Close())
	path := filepath.Join(directory, journalDatabaseName)

	rewrite, err := sql.Open("sqlite", dbDSN(path, false))
	require.NoError(t, err)
	_, err = rewrite.ExecContext(context.Background(), "PRAGMA user_version=1")
	require.NoError(t, err)
	require.NoError(t, rewrite.Close())

	_, err = OpenJournal(directory)
	requireJournalError(
		t, err, ErrSchema, StageJournalOpen, ReasonSchema,
	)
}

func TestLiveJournalRowsLeavesAbsentJournalInventoryUnchanged(t *testing.T) {
	directory := t.TempDir()
	for _, path := range []string{directory, filepath.Join(directory, "absent")} {
		live, err := LiveJournalRows(path)
		require.NoError(t, err)
		assert.Zero(t, live)
	}
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestLiveJournalRowsCountsAFrozenV2Journal(t *testing.T) {
	directory := legacyJournalDirectory(t)
	live, err := LiveJournalRows(directory)
	require.NoError(t, err)
	assert.Equal(t, int64(1), live, "a pre-v3 journal's live row was not counted")
}

func settingsJournalFixture(t *testing.T) (*Journal, [32]byte) {
	t.Helper()
	journal, _ := newJournal(t)
	var vault [32]byte
	vault[0] = 0x62
	return journal, vault
}

func settingsJournalIntent(vault [32]byte, written SettingsValue) SettingsJournalIntent {
	return SettingsJournalIntent{
		Vault: vault,
		Anchor: SettingsJournalAnchor{
			TargetID: "desktop", SchemaID: "org.gnome.desktop.interface",
			Path: "/org/gnome/desktop/interface/", Key: "color-scheme",
		},
		Prior:             SettingsValue{Present: true, Type: "s", Text: "'default'"},
		Written:           written,
		SeenFloorRevision: 1,
	}
}

func TestSettingsJournalRecordsAndCompletesAnIntent(t *testing.T) {
	ctx := context.Background()
	journal, vault := settingsJournalFixture(t)
	written := SettingsValue{Present: true, Type: "s", Text: "'prefer-dark'"}
	entry, err := journal.BeginSettingsJournal(ctx, settingsJournalIntent(vault, written))
	require.NoError(t, err)
	assert.Equal(t, JournalStatePending, entry.State)

	live, err := journal.LiveSettingsEntries(ctx)
	require.NoError(t, err)
	require.Len(t, live, 1)
	assert.Equal(t, entry.Anchor, live[0].Anchor)
	assert.Equal(t, written, live[0].Written)

	require.NoError(t, journal.CompleteSettingsJournal(ctx, entry, written))
	live, err = journal.LiveSettingsEntries(ctx)
	require.NoError(t, err)
	assert.Empty(t, live)
	require.NoError(t, journal.CheckSettingsAdmission(ctx, 1))
}

func TestSettingsJournalRefusesACompletionThatDoesNotMatchTheWrittenImage(t *testing.T) {
	ctx := context.Background()
	journal, vault := settingsJournalFixture(t)
	entry, err := journal.BeginSettingsJournal(
		ctx, settingsJournalIntent(vault, SettingsValue{Present: true, Type: "s", Text: "'prefer-dark'"}),
	)
	require.NoError(t, err)
	err = journal.CompleteSettingsJournal(ctx, entry, SettingsValue{Present: true, Type: "s", Text: "'other'"})
	require.Error(t, err)
	live, liveErr := journal.LiveSettingsEntries(ctx)
	require.NoError(t, liveErr)
	assert.Len(t, live, 1)
}

func TestSettingsJournalResolvesAnInterruptedIntentFromObservation(t *testing.T) {
	ctx := context.Background()
	journal, vault := settingsJournalFixture(t)
	written := SettingsValue{Present: true, Type: "s", Text: "'prefer-dark'"}
	_, err := journal.BeginSettingsJournal(ctx, settingsJournalIntent(vault, written))
	require.NoError(t, err)

	resolutions, err := journal.ResolveInterruptedSettings(
		ctx,
		func(SettingsJournalAnchor) (SettingsValue, error) { return written, nil },
	)
	require.NoError(t, err)
	require.Len(t, resolutions, 1)
	assert.Equal(t, JournalOutcomeApplied, resolutions[0].Outcome)

	_, err = journal.BeginSettingsJournal(ctx, settingsJournalIntent(vault, written))
	require.NoError(t, err)
	resolutions, err = journal.ResolveInterruptedSettings(
		ctx,
		func(SettingsJournalAnchor) (SettingsValue, error) {
			return SettingsValue{}, errors.New("backend unavailable")
		},
	)
	require.NoError(t, err)
	require.Len(t, resolutions, 1, "an unobservable row produced no resolution")
	assert.Equal(t, JournalOutcomeUnobserved, resolutions[0].Outcome)
	live, liveErr := journal.LiveSettingsEntries(ctx)
	require.NoError(t, liveErr)
	assert.Len(t, live, 1, "an unobservable row was retired")
}

func TestSettingsJournalResolvesAPriorImageAsFailedAndAnythingElseAsIndeterminate(t *testing.T) {
	ctx := context.Background()
	journal, vault := settingsJournalFixture(t)
	intent := settingsJournalIntent(vault, SettingsValue{Present: true, Type: "s", Text: "'prefer-dark'"})

	_, err := journal.BeginSettingsJournal(ctx, intent)
	require.NoError(t, err)
	resolutions, err := journal.ResolveInterruptedSettings(
		ctx,
		func(SettingsJournalAnchor) (SettingsValue, error) { return intent.Prior, nil },
	)
	require.NoError(t, err)
	require.Len(t, resolutions, 1)
	assert.Equal(t, JournalOutcomeFailed, resolutions[0].Outcome)

	_, err = journal.BeginSettingsJournal(ctx, intent)
	require.NoError(t, err)
	resolutions, err = journal.ResolveInterruptedSettings(
		ctx,
		func(SettingsJournalAnchor) (SettingsValue, error) {
			return SettingsValue{Present: true, Type: "s", Text: "'third-party'"}, nil
		},
	)
	require.NoError(t, err)
	require.Len(t, resolutions, 1)
	assert.Equal(t, JournalOutcomeIndeterminate, resolutions[0].Outcome)

	err = journal.CheckSettingsAdmission(ctx, 1)
	var blocked *JournalBlockedError
	require.ErrorAs(t, err, &blocked)
}

func TestSettingsJournalBlocksAdmissionForALiveRow(t *testing.T) {
	ctx := context.Background()
	journal, vault := settingsJournalFixture(t)
	_, err := journal.BeginSettingsJournal(ctx, settingsJournalIntent(vault, SettingsValue{}))
	require.NoError(t, err)

	err = journal.CheckSettingsAdmission(ctx, 0)
	var blocked *JournalBlockedError
	require.ErrorAs(t, err, &blocked)
	assert.Equal(t, JournalStatePending, blocked.State)
}

func TestSettingsJournalRefusesAResetIntentThatCarriesAValue(t *testing.T) {
	ctx := context.Background()
	journal, vault := settingsJournalFixture(t)
	intent := settingsJournalIntent(vault, SettingsValue{Present: false, Type: "s", Text: "'value'"})
	_, err := journal.BeginSettingsJournal(ctx, intent)
	require.Error(t, err)
}

func TestLiveJournalRowsCountsSettingsIntents(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	journal, err := OpenJournal(directory)
	require.NoError(t, err)
	var vault [32]byte
	vault[0] = 0x62
	_, err = journal.BeginSettingsJournal(ctx, settingsJournalIntent(vault, SettingsValue{}))
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	live, err := LiveJournalRows(directory)
	require.NoError(t, err)
	assert.Equal(t, int64(1), live)
}

func TestCheckAdmissionCountsALiveSettingsRow(t *testing.T) {
	ctx := context.Background()
	journal, vault := settingsJournalFixture(t)
	_, err := journal.BeginSettingsJournal(ctx, settingsJournalIntent(vault, SettingsValue{}))
	require.NoError(t, err)

	err = journal.CheckAdmission(ctx, 1)
	var blocked *JournalBlockedError
	require.ErrorAs(t, err, &blocked, "the admission budget ignored a live settings row")

	live, liveErr := journal.LiveSettingsEntries(ctx)
	require.NoError(t, liveErr)
	require.Len(t, live, 1)
	require.NoError(t, journal.FailSettingsJournal(ctx, live[0]))
	require.NoError(t, journal.CheckAdmission(ctx, 1))
}

func fixturePackedSummary() SegmentSummary {
	return SegmentSummary{TargetID: "files", Form: PayloadFormPacked, BlobCID: []byte{0x55, 0x12}, BlobSize: 4096}
}

func fixtureEntriesSummary() SegmentSummary {
	cidValue, _ := publication.RawPayloadCID([]byte("entry"))
	return SegmentSummary{
		TargetID: "desktop", Form: PayloadFormFileSet,
		Entries: []PayloadEntryReference{{Path: "init.lua", CID: cidValue, Size: 5}},
	}
}

func fixtureSettingsSummary() SegmentSummary {
	return SegmentSummary{TargetID: "shell", Form: PayloadFormSettings, Settings: [32]byte{0x01}}
}

func TestStoredAttemptWireCarriesEverySegmentForm(t *testing.T) {
	summaries := []SegmentSummary{fixtureEntriesSummary(), fixturePackedSummary(), fixtureSettingsSummary()}
	encoded, err := encodeSegmentSummaries(summaries)
	require.NoError(t, err)

	wire := attemptCoreWire{
		Version:               3,
		AttemptID:             bytes.Repeat([]byte{1}, 16),
		DatabaseID:            bytes.Repeat([]byte{2}, 32),
		SnapshotCID:           []byte{3},
		HeadCID:               []byte{4},
		Segments:              segmentSummariesToWire(summaries),
		CandidateConfirmation: bytes.Repeat([]byte{6}, 32),
		InitialViewDigest:     bytes.Repeat([]byte{7}, 32),
	}
	coreBytes, err := encodeAttemptCore(wire)
	require.NoError(t, err)
	decoded, err := decodeAttemptCore(coreBytes)
	require.NoError(t, err)
	assert.Equal(t, wire, decoded)

	roundTrip, err := decodeSegmentSummaries(encoded)
	require.NoError(t, err)
	assert.Equal(t, summaries, roundTrip)
}

func TestStoredFloorWireCarriesEverySegmentForm(t *testing.T) {
	summaries := []SegmentSummary{fixtureEntriesSummary(), fixturePackedSummary(), fixtureSettingsSummary()}
	encoded, err := encodeSegmentSummaries(summaries)
	require.NoError(t, err)
	decoded, err := decodeSegmentSummaries(encoded)
	require.NoError(t, err)
	assert.Equal(t, summaries, decoded)

	floor := Floor{
		DatabaseID: [32]byte{1}, Revision: 1, Generation: 1, Provenance: ProvenanceFirst,
		AnchorCID: []byte{2}, Binding: Binding{AccountDID: testDID, Repository: "at://" + testDID},
		Head: []byte{3}, SnapshotKey: "0000000000000000", RecordCID: []byte{4},
		Segments: summaries,
	}
	floorBytes, err := encodeFloor(floor)
	require.NoError(t, err)
	roundTrip, err := decodeFloor(floorBytes)
	require.NoError(t, err)
	assert.Equal(t, summaries, roundTrip.Segments)
}

func TestSegmentSummariesRefuseAtTheDocumentedBounds(t *testing.T) {
	require.Error(t, validateSegmentSummaries(nil))
	require.Error(t, validateSegmentSummaries([]SegmentSummary{{TargetID: "files", Form: PayloadFormPacked}}))
	require.Error(t, validateSegmentSummaries([]SegmentSummary{{TargetID: "files", Form: PayloadFormFileSet}}))
	require.Error(t, validateSegmentSummaries([]SegmentSummary{{TargetID: "files", Form: PayloadFormSettings}}))
	require.Error(t, validateSegmentSummaries([]SegmentSummary{
		{TargetID: "b", Form: PayloadFormPacked, BlobCID: []byte{1}, BlobSize: 1},
		{TargetID: "a", Form: PayloadFormPacked, BlobCID: []byte{1}, BlobSize: 1},
	}))
	require.NoError(t, validateSegmentSummaries([]SegmentSummary{fixturePackedSummary()}))
}

func TestAttemptSegmentsMustMatchTheirSnapshotRecord(t *testing.T) {
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion,
		Vault:         [32]byte{1},
		PublicationID: [16]byte{1},
		Segments: []publication.SnapshotSegment{
			{
				Target: fixturePackedTarget(),
				Form:   publication.SegmentFormPacked,
				Blob: publication.BlobReference{
					CID:      mustPayloadRawCID(t, []byte("payload")),
					Size:     4096,
					MIMEType: publication.SnapshotBlobMIMEType,
				},
			},
		},
	}
	segments := summariesOfRecord(record.Segments)
	encoded, err := encodeSegmentSummaries(segments)
	require.NoError(t, err)
	wire := attemptCoreWire{Version: 3, Segments: segmentSummariesToWire(segments)}
	assert.Equal(t, segments, func() []SegmentSummary {
		decoded, err := segmentSummariesFromWire(wire.Segments)
		require.NoError(t, err)
		return decoded
	}())
	assert.NotEmpty(t, encoded)
}

func TestSegmentConsumersRefuseTheWrongForm(t *testing.T) {
	packed := fixturePackedSummary()
	entries := fixtureEntriesSummary()
	settings := fixtureSettingsSummary()

	assert.Nil(t, testFileSet(packed))
	assert.NotNil(t, testFileSet(entries))
	assert.Equal(t, entries.Entries, fileSetEntries(entries))
	assert.Nil(t, fileSetEntries(packed))
	assert.Empty(t, testBlobCID(entries))
	assert.Empty(t, testBlobSize(settings))

	require.NoError(t, validateSegmentMaterialLimits(entries, DefaultAttemptLimits()))
}

func TestSegmentEvidenceHeadBindingCarriesNoPayloadCID(t *testing.T) {
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion,
		Vault:         [32]byte{1},
		PublicationID: [16]byte{1},
		Segments: []publication.SnapshotSegment{
			{
				Target: fixturePackedTarget(),
				Form:   publication.SegmentFormPacked,
				Blob: publication.BlobReference{
					CID:      mustPayloadRawCID(t, []byte("payload")),
					Size:     4096,
					MIMEType: publication.SnapshotBlobMIMEType,
				},
			},
		},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: record.Vault, SnapshotCID: recordCID,
	})
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	assert.NoError(t, publication.VerifyHeadBinding(head, raw, key))
	assert.NotContains(t, string(head), "blobCid")
}

const (
	layoutBindingDID      = "did:plc:abcdefghijklmnopqrstuvwx"
	layoutBindingVaultB64 = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	layoutBindingProfile  = "systems.lamb.dottie.vaultSnapshotV2+systems.lamb.dottie.vaultHeadV2;schemaVersion=2"
)

func layoutBinding() Binding {
	binding := Binding{
		AccountDID: layoutBindingDID,
		Backend:    BackendPublicRepo,
		Repository: "at://" + layoutBindingDID,
		Vault:      [32]byte{0x01},
	}
	return binding
}

func TestBindingKeyLayoutWireIsByteCompatibleForOriginalAndExplicitForExtra(t *testing.T) {
	original := layoutBinding()
	encoded, err := encodeBinding(original)
	require.NoError(t, err)
	assert.True(t,
		bytes.Equal(encoded, []byte(
			`{"accountDid":"`+layoutBindingDID+`","backend":"public-repo","repository":"at://`+layoutBindingDID+
				`","vault":"`+layoutBindingVaultB64+`","profile":"`+layoutBindingProfile+`"}`,
		)),
		"original binding encoding changed: %s",
		encoded,
	)

	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	encodedExtra, err := encodeBinding(extra)
	require.NoError(t, err)
	assert.True(t,
		bytes.Equal(encodedExtra, []byte(
			`{"accountDid":"`+layoutBindingDID+`","backend":"public-repo","repository":"at://`+layoutBindingDID+
				`","vault":"`+layoutBindingVaultB64+`","profile":"`+layoutBindingProfile+
				`","layout":"extra"}`,
		)),
		"extra binding encoding changed: %s",
		encodedExtra,
	)

	for _, test := range []struct {
		name    string
		encoded []byte
		want    publication.KeyLayout
	}{{"original", encoded, publication.KeyLayoutOriginal}, {"extra", encodedExtra, publication.KeyLayoutExtra}} {
		t.Run(test.name, func(t *testing.T) {
			var wire bindingWire
			require.NoError(t, strictJSON(test.encoded, &wire))
			decoded, err := bindingFromWire(wire)
			require.NoError(t, err)
			assert.Equal(t, test.want, decoded.KeyLayout)
			reencoded, err := encodeBinding(decoded)
			require.NoError(t, err)
			assert.Equal(t, test.encoded, reencoded)
		})
	}

	require.Error(t, strictJSON(
		[]byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`"`,
				`"profile":"`+layoutBindingProfile+`","layout":""`,
				1,
			),
		),
		&bindingWire{},
	))
	var explicitOriginal bindingWire
	require.NoError(t, strictJSON(
		[]byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`"`,
				`"profile":"`+layoutBindingProfile+`","layout":"original"`,
				1,
			),
		),
		&explicitOriginal,
	))
	_, err = bindingFromWire(explicitOriginal)
	require.Error(t, err)
	require.Error(t, strictJSON(
		[]byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`"`,
				`"profile":"`+layoutBindingProfile+`","layout":"extra","layout":"extra"`,
				1,
			),
		),
		&bindingWire{},
	))
}

func TestBindingDirectJSONOmitsOriginalLayout(t *testing.T) {
	original := layoutBinding()
	encoded, err := canonicalJSON(original)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), `"layout"`)

	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	encodedExtra, err := canonicalJSON(extra)
	require.NoError(t, err)
	assert.Contains(t, string(encodedExtra), `"layout":"extra"`)
}

func TestBindingKeyLayoutIsPartOfBindingIdentity(t *testing.T) {
	original := layoutBinding()
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	assert.False(t, sameBinding(original, extra))
	assert.True(t, sameBinding(original, original))
	assert.True(t, sameBinding(extra, extra))
}

func TestBindingKeyLayoutRejectsUnsupportedValues(t *testing.T) {
	binding := layoutBinding()
	binding.KeyLayout = "future"
	encoded, err := encodeBinding(binding)
	require.NoError(t, err)
	var wire bindingWire
	require.NoError(t, strictJSON(encoded, &wire))
	_, err = bindingFromWire(wire)
	require.Error(t, err)
	assert.True(t, bytes.Contains(encoded, []byte(`"layout":"future"`)))
}

func TestAttemptHistoryEncodingKeepsOriginalLayoutBytes(t *testing.T) {
	binding := layoutBinding()
	original := Attempt{CapturedFloor: &Floor{Binding: binding}}
	encoded, err := canonicalJSON(original)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), `"layout"`)

	extraBinding := binding
	extraBinding.KeyLayout = publication.KeyLayoutExtra
	extra := Attempt{CapturedFloor: &Floor{Binding: extraBinding}}
	extraEncoded, err := canonicalJSON(extra)
	require.NoError(t, err)
	assert.Contains(t, string(extraEncoded), `"layout":"extra"`)
	assert.Equal(t, string(encoded), strings.Replace(string(extraEncoded), `,"layout":"extra"`, "", 1))
}

const testDID = "did:plc:abcdefghijklmnopqrstuvwx"

func fixturePackedTarget() model.Target {
	return model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
}

func mustPayloadRawCID(t *testing.T, payload []byte) []byte {
	t.Helper()
	cidValue, err := publication.RawPayloadCID(payload)
	require.NoError(t, err)
	return cidValue
}

func testSegmentsOf(value any) []SegmentSummary {
	switch typed := value.(type) {
	case Floor:
		return typed.Segments
	case *Floor:
		return typed.Segments
	case Attempt:
		return typed.Segments
	case *Attempt:
		return typed.Segments
	case attemptCoreWire:
		segments, _ := segmentSummariesFromWire(typed.Segments)
		return segments
	case *attemptCoreWire:
		segments, _ := segmentSummariesFromWire(typed.Segments)
		return segments
	case []SegmentSummary:
		return typed
	case SegmentSummary:
		return []SegmentSummary{typed}
	case *SegmentSummary:
		return []SegmentSummary{*typed}
	}
	return nil
}

func testBlobCID(value any) []byte {
	for _, summary := range testSegmentsOf(value) {
		if summary.Form == PayloadFormPacked {
			return summary.BlobCID
		}
	}
	return nil
}

func testBlobSize(value any) uint64 {
	for _, summary := range testSegmentsOf(value) {
		if summary.Form == PayloadFormPacked {
			return summary.BlobSize
		}
	}
	return 0
}

func testFileSet(value any) *FileSetPayload {
	for _, summary := range testSegmentsOf(value) {
		if summary.Form == PayloadFormFileSet {
			return &FileSetPayload{Entries: summary.Entries}
		}
	}
	return nil
}

func fileSetEntries(value any) []PayloadEntryReference {
	fileSet := testFileSet(value)
	if fileSet == nil {
		return nil
	}
	return fileSet.Entries
}

func TestPublicationAttemptEventWireGolden(t *testing.T) {
	var state [32]byte
	for index := range state {
		state[index] = 1
	}
	body, digest, err := makeAttemptEvent([16]byte{}, 1, "created", nil, nil, state)
	require.NoError(t, err)
	expected := []byte(
		`{"version":1,"ordinal":1,"kind":"created","previousDigest":null,"evidence":null,"stateDigest":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}`,
	)
	assert.Equal(t, expected, body)
	assert.Equal(t, "4cca5c1ed41e941993eed3c77c2caf12e14beb471355ed19ecc92830150a97b0", hex.EncodeToString(digest))
}

func TestPublicationAttemptEvidenceWireRejectsNoncanonicalAndUnknownData(t *testing.T) {
	wire := attemptEvidenceWire{
		Version:         1,
		Role:            "retirement",
		AttemptedKey:    "0000000000000000",
		AttemptedRecord: []byte{1, 2, 3},
		Outcome:         string(OutcomeNotSubmitted),
	}
	encoded, err := encodeAttemptEvidence(wire)
	require.NoError(t, err)
	var decoded attemptEvidenceWire
	require.NoError(t, strictJSON(encoded, &decoded))
	assert.Equal(t, wire, decoded)

	unknown := bytes.Clone(encoded)
	unknown[len(unknown)-1] = ','
	unknown = append(unknown, []byte(`"unknown":true}`)...)
	require.Error(t, strictJSON(unknown, &decoded))
	duplicate := append([]byte(`{"version":1,`), encoded[1:]...)
	require.Error(t, strictJSON(duplicate, &decoded))
	noncanonical := append([]byte{' '}, encoded...)
	require.Error(t, strictJSON(noncanonical, &decoded))
	assert.Error(t, strictJSON([]byte{0xff}, &decoded))
}

func FuzzPublicationAttemptEvidenceWire(f *testing.F) {
	valid, err := encodeAttemptEvidence(
		attemptEvidenceWire{
			Version:         1,
			Role:            "retirement",
			AttemptedKey:    "0000000000000000",
			AttemptedRecord: []byte{1},
			Outcome:         string(OutcomeNotSubmitted),
		},
	)
	require.NoError(f, err)
	f.Add(valid)
	f.Add([]byte(`{"version":1,"version":1}`))
	f.Add([]byte(`{"version":1,"unknown":true}`))
	f.Add([]byte{0x80})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		var wire attemptEvidenceWire
		if strictJSON(data, &wire) == nil {
			canonical, err := canonicalJSON(wire)
			require.NoError(t, err)
			assert.Equal(t, data, canonical)
		}
	})
}

func TestStrictPrivateJSONRejectsDuplicateUnknownTrailingAndArrayBinary(t *testing.T) {
	wire := bindingToWire(
		Binding{
			AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
			Backend:    BackendPublicRepo,
			Repository: "at://did:plc:abcdefghijklmnopqrstuvwx",
			Vault:      [32]byte{1},
		},
	)
	encoded, err := canonicalJSON(wire)
	require.NoError(t, err)
	var decoded bindingWire
	require.NoError(t, strictJSON(encoded, &decoded))
	for _, invalid := range [][]byte{
		[]byte(strings.Replace(string(encoded), `"backend":"public-repo"`, `"backend":"public-repo","backend":"spaces"`, 1)),
		[]byte(strings.TrimSuffix(string(encoded), `}`) + `,"extension":true}`),
		append(bytes.Clone(encoded), []byte(` {}`)...),
		[]byte(strings.Replace(string(encoded), `"vault":"`, `"vault":[`, 1)),
	} {
		assert.Error(t, strictJSON(invalid, &decoded))
	}
}

func TestSuppliedSetFramingBindsCountAndLengths(t *testing.T) {
	blocks := []SnapshotBlock{{Key: "0000000000000000", Raw: []byte{1}}, {Key: "0000000000000001", Raw: []byte{2, 3}}}
	framed := makeSetDigest(blocks)
	independentlyFramed := independentSetDigest(blocks)
	assert.Equal(t, independentlyFramed, framed)
	ambiguousPartition := []SnapshotBlock{
		{Key: "0000000000000000", Raw: []byte{1, 2}},
		{Key: "0000000000000001", Raw: []byte{3}},
	}
	assert.NotEqual(t, framed, makeSetDigest(ambiguousPartition))
	assert.NotEqual(t, framed, makeSetDigest(blocks[:1]))
}

func independentSetDigest(blocks []SnapshotBlock) [32]byte {
	hash := sha256.New()
	hash.Write([]byte("systems.lamb.dottie.local-record-set.v1"))
	hash.Write([]byte{0})
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(blocks)))
	hash.Write(count[:])
	for _, block := range blocks {
		hash.Write([]byte(block.Key))
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(block.Raw)))
		hash.Write(length[:])
		hash.Write(block.Raw)
	}
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func FuzzStrictPrivateWireJSON(f *testing.F) {
	wire := stateTokenWire{
		Version:    1,
		DatabaseID: bytes.Repeat([]byte{0x5a}, 32),
		Revision:   1,
		Generation: 1,
		Binding: bindingWire{
			AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
			Backend:    string(BackendPublicRepo),
			Repository: "at://did:plc:abcdefghijklmnopqrstuvwx",
			Vault:      bytes.Repeat([]byte{0x31}, 32),
			Profile:    storageProfile,
		},
		Limits: limitsToWire(DefaultLimits()),
		Floor:  nil,
	}
	valid, err := canonicalJSON(wire)
	require.NoError(f, err)
	f.Add(valid)
	f.Add([]byte(`{"version":1,"version":1}`))
	f.Add([]byte{0x80})
	f.Fuzz(func(t *testing.T, encoded []byte) {
		if len(encoded) > 32<<10 {
			return
		}
		var decoded stateTokenWire
		if err := strictJSON(encoded, &decoded); err != nil {
			return
		}
		canonical, err := canonicalJSON(decoded)
		require.NoError(t, err)
		assert.Equal(t, canonical, encoded)
	})
}
