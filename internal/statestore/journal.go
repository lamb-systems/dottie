package statestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite" // registers the sqlite driver with database/sql

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
)

const journalApplicationID = 0x44544a31

const (
	StageJournalOpen Stage = "journal_open"
	StageJournal     Stage = "journal"

	ReasonJournalEntry       Reason = "journal_entry"
	ReasonJournalBackup      Reason = "journal_backup"
	ReasonJournalObservation Reason = "journal_observation"
	ReasonJournalBlocked     Reason = "journal_blocked"
	ReasonJournalIntent      Reason = "journal_intent"
)

const (
	journalDatabaseName = "journal.db"
	journalLockName     = "journal.db.lock"
	journalWalName      = "journal.db-wal"
	journalShmName      = "journal.db-shm"
	journalLeaseName    = "journal.db.apply.lock"
)

const (
	journalSchemaVersion        = 3
	journalSchema2Version       = 2
	journalMaxBackupBytes int64 = 8 << 20
	journalMaxTotalBytes  int64 = 256 << 20
	journalMaxEntries           = 4096
	journalMaxPathBytes         = 4096
	journalMaxTextBytes         = 64
)

const (
	journalBackupsStatement = "CREATE TABLE backups (digest BLOB PRIMARY KEY, size INTEGER NOT NULL, data BLOB NOT NULL)"
	journalEntriesStatement = "CREATE TABLE journal (entry INTEGER PRIMARY KEY, vault BLOB NOT NULL, operation TEXT NOT NULL, stage TEXT NOT NULL, state TEXT NOT NULL, destination_dir BLOB NOT NULL, destination_path TEXT NOT NULL, anchor_path BLOB NOT NULL, anchor_device INTEGER NOT NULL, anchor_inode INTEGER NOT NULL, preimage_digest BLOB, preimage_size INTEGER, preimage_mode INTEGER, postimage_digest BLOB, postimage_size INTEGER, postimage_mode INTEGER, backup_digest BLOB REFERENCES backups(digest), seen_floor_revision INTEGER NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL)"
	journalLiveStatement    = "CREATE INDEX journal_live ON journal(state, stage)"
)

var journalSchemaStatements = []string{
	journalBackupsStatement, journalEntriesStatement, journalLiveStatement,
	settingsJournalStatement, settingsJournalLiveStatement,
}

var journalSchema2Statements = []string{journalBackupsStatement, journalEntriesStatement, journalLiveStatement}

var journalSchema2Objects = map[string]string{
	"backups":      "table",
	"journal":      "table",
	"journal_live": "index",
}

var journalSchemaObjects = map[string]string{
	"backups":               "table",
	"journal":               "table",
	"journal_live":          "index",
	"settings_journal":      "table",
	"settings_journal_live": "index",
}

type JournalState string
type JournalStage string
type JournalOutcome string

const (
	JournalStatePending       JournalState = "pending"
	JournalStateApplied       JournalState = "applied"
	JournalStateFailed        JournalState = "failed"
	JournalStateIndeterminate JournalState = "indeterminate"
	JournalStateRolledBack    JournalState = "rolled-back"
)

const (
	JournalStageApplyPending     JournalStage = "apply-pending"
	JournalStageApplyComplete    JournalStage = "apply-complete"
	JournalStageApplyFailed      JournalStage = "apply-failed"
	JournalStageIndeterminate    JournalStage = "indeterminate"
	JournalStageRollbackPending  JournalStage = "rollback-pending"
	JournalStageRollbackComplete JournalStage = "rollback-complete"
)

const (
	JournalOutcomeApplied         JournalOutcome = "applied"
	JournalOutcomeFailed          JournalOutcome = "failed"
	JournalOutcomeRolledBack      JournalOutcome = "rolled-back"
	JournalOutcomeIndeterminate   JournalOutcome = "indeterminate"
	JournalOutcomeRollbackPending JournalOutcome = "rollback-pending"
	JournalOutcomeUnobserved      JournalOutcome = "unobserved"
)

type ObservedFile struct {
	Present bool
	Digest  [32]byte
	Size    uint64
	Mode    uint32
}

type JournalAnchor struct {
	Path   string
	Device int64
	Inode  int64
}

func NewJournalAnchor(path string, info os.FileInfo) (JournalAnchor, bool) {
	if info == nil {
		return JournalAnchor{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return JournalAnchor{}, false
	}
	return JournalAnchor{Path: path, Device: int64(stat.Dev), Inode: int64(stat.Ino)}, true
}

type JournalIntent struct {
	Vault             [32]byte
	Operation         string
	DestinationDir    string
	DestinationPath   string
	Anchor            JournalAnchor
	Preimage          *ObservedFile
	PreimageBytes     []byte
	Postimage         ObservedFile
	SeenFloorRevision uint64
}

type JournalEntry struct {
	Entry             int64
	Vault             [32]byte
	Operation         string
	Stage             JournalStage
	State             JournalState
	DestinationDir    string
	DestinationPath   string
	Anchor            JournalAnchor
	Preimage          *ObservedFile
	Postimage         ObservedFile
	BackupDigest      *[32]byte
	SeenFloorRevision uint64
	Created           int64
	Updated           int64
}

type JournalLease struct {
	lock *platform.Lock
}

type JournalResolution struct {
	Entry   int64
	Outcome JournalOutcome
}

type JournalBlockedError struct {
	Entry             int64
	State             JournalState
	Stage             JournalStage
	SeenFloorRevision uint64
	FloorRevision     uint64
}

func (e *JournalBlockedError) Error() string {
	return fmt.Sprintf(
		"publication state: %s/%s/%s: entry %d is %s/%s at seen floor revision %d above %d",
		className(ErrContinuity),
		StageJournal,
		ReasonJournalBlocked,
		e.Entry,
		e.State,
		e.Stage,
		e.SeenFloorRevision,
		e.FloorRevision,
	)
}

func (e *JournalBlockedError) Unwrap() error {
	return classified(ErrContinuity, StageJournal, ReasonJournalBlocked)
}

type Journal struct {
	db        *sqliteFile
	directory string
}

func ObservedJournalFile(data []byte) ObservedFile {
	return ObservedFile{Present: true, Digest: sha256.Sum256(data), Size: uint64(len(data))}
}

func OpenJournal(directory string) (*Journal, error) {
	file, err := openSQLiteFile(directory, sqliteFileConfig{
		LockName:     journalLockName,
		DatabaseName: journalDatabaseName,
		Preflight:    preflightJournalFiles,
		Prepare:      prepareJournalSchema,
	}, nil)
	if err != nil {
		return nil, classifySQLiteOpenError(StageJournalOpen, err)
	}
	transferred := false
	defer func() {
		if !transferred {
			_ = file.Close()
		}
	}()
	if file.Created() {
		if err := os.Chmod(filepath.Join(directory, journalDatabaseName), 0o600); err != nil {
			return nil, classified(ErrStorage, StageJournalOpen, ReasonIO)
		}
	}
	if err := secureJournalSidecars(directory); err != nil {
		return nil, classified(ErrStorage, StageJournalOpen, ReasonIO)
	}
	if err := file.SyncRoot(); err != nil {
		return nil, classified(ErrStorage, StageJournalOpen, ReasonIO)
	}
	if err := preflightJournalFiles(directory); err != nil {
		return nil, classified(ErrInvalid, StageJournalOpen, ReasonBinding)
	}
	transferred = true
	return &Journal{db: file, directory: directory}, nil
}

func (j *Journal) Close() error {
	if j.db != nil && j.db.Close() != nil {
		return classified(ErrStorage, StageJournal, ReasonIO)
	}
	return nil
}

func (j *Journal) AcquireApplyLease(ctx context.Context) (*JournalLease, error) {
	if err := j.checkContext(ctx, StageJournal); err != nil {
		return nil, err
	}
	lock, err := platform.LockFile(filepath.Join(j.directory, journalLeaseName))
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, classified(ErrLocked, StageJournal, ReasonLocked)
		}
		return nil, classified(ErrStorage, StageJournal, ReasonIO)
	}
	return &JournalLease{lock: lock}, nil
}

func (l *JournalLease) Close() error {
	if l == nil || l.lock == nil {
		return nil
	}
	lock := l.lock
	l.lock = nil
	if err := lock.Close(); err != nil {
		return classified(ErrStorage, StageJournal, ReasonIO)
	}
	return nil
}

func LiveJournalRows(directory string) (int64, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return 0, classified(ErrInvalid, StageJournal, ReasonBinding)
	}
	databasePath := filepath.Join(directory, journalDatabaseName)
	info, err := os.Lstat(databasePath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, classified(ErrStorage, StageJournal, ReasonIO)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, classified(ErrInvalid, StageJournal, ReasonBinding)
	}
	db, err := sql.Open("sqlite", dbDSN(databasePath, true))
	if err != nil {
		return 0, classified(ErrStorage, StageJournal, ReasonIO)
	}
	defer func() { _ = db.Close() }()
	count, err := queryInt64(
		context.Background(),
		db,
		"SELECT count(*) FROM journal WHERE state=? OR state=? OR (state=? AND stage=?)",
		string(JournalStatePending),
		string(JournalStateIndeterminate),
		string(JournalStateApplied),
		string(JournalStageRollbackPending),
	)
	if err != nil {
		return 0, classified(ErrStorage, StageJournal, ReasonIO)
	}
	settings, err := queryInt64(
		context.Background(),
		db,
		"SELECT count(*) FROM settings_journal WHERE state=? OR state=?",
		string(JournalStatePending),
		string(JournalStateIndeterminate),
	)
	if err != nil {
		if !sqliteTableAbsent(err) {
			return 0, classified(ErrStorage, StageJournal, ReasonIO)
		}
		settings = 0
	}
	return count + settings, nil
}

func (j *Journal) checkContext(ctx context.Context, stage Stage) error {
	return j.db.CheckContext(ctx, stage)
}

func (j *Journal) withTx(ctx context.Context, stage Stage, fn func(*sql.Tx) error) error {
	return j.db.WithTx(ctx, stage, fn)
}

func (j *Journal) BeginJournal(ctx context.Context, intent JournalIntent) (JournalEntry, error) {
	if err := validateJournalIntent(intent); err != nil {
		return JournalEntry{}, err
	}
	var written JournalEntry
	err := j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
		rows, err := queryInt64(ctx, tx, "SELECT count(*) FROM journal")
		if err != nil {
			return queryReadError(ctx, StageJournal, err)
		}
		if rows >= journalMaxEntries {
			return classified(ErrLimit, StageJournal, ReasonCapacity)
		}
		var backupSize int64
		if intent.Preimage != nil {
			backupSize = int64(len(intent.PreimageBytes))
			existing, found, err := readBackupSize(ctx, tx, intent.Preimage.Digest)
			if err != nil {
				return err
			}
			if found {
				if existing != backupSize {
					return classified(ErrSchema, StageJournal, ReasonCorrupt)
				}
				stored, err := readBackupData(ctx, tx, intent.Preimage.Digest, backupSize)
				if err != nil {
					return err
				}
				if sha256.Sum256(stored) != intent.Preimage.Digest {
					return classified(ErrSchema, StageJournal, ReasonCorrupt)
				}
			} else {
				total, err := queryInt64(ctx, tx, "SELECT COALESCE(SUM(size),0) FROM backups")
				if err != nil {
					return queryReadError(ctx, StageJournal, err)
				}
				if total < 0 || backupSize < 0 || total > journalMaxTotalBytes-backupSize {
					return classified(ErrLimit, StageJournal, ReasonCapacity)
				}
				if _, err := tx.ExecContext(
					ctx,
					"INSERT INTO backups(digest,size,data) VALUES (?,?,?)",
					intent.Preimage.Digest[:],
					backupSize,
					intent.PreimageBytes,
				); err != nil {
					return err
				}
			}
		}
		now := time.Now().Unix()
		var preimageDigest, preimageSize, preimageMode, backupDigest, postimageDigest, postimageSize, postimageMode any
		if intent.Preimage != nil {
			preimageDigest = intent.Preimage.Digest[:]
			preimageSize = int64(intent.Preimage.Size)
			preimageMode = int64(intent.Preimage.Mode)
			backupDigest = intent.Preimage.Digest[:]
		}
		if intent.Postimage.Present {
			postimageDigest = intent.Postimage.Digest[:]
			postimageSize = int64(intent.Postimage.Size)
			postimageMode = int64(intent.Postimage.Mode)
		}
		result, err := tx.ExecContext(
			ctx,
			"INSERT INTO journal(entry,vault,operation,stage,state,destination_dir,destination_path,anchor_path,anchor_device,anchor_inode,preimage_digest,preimage_size,preimage_mode,postimage_digest,postimage_size,postimage_mode,backup_digest,seen_floor_revision,created,updated) VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
			intent.Vault[:],
			intent.Operation,
			string(JournalStageApplyPending),
			string(JournalStatePending),
			[]byte(intent.DestinationDir),
			intent.DestinationPath,
			[]byte(intent.Anchor.Path),
			intent.Anchor.Device,
			intent.Anchor.Inode,
			preimageDigest,
			preimageSize,
			preimageMode,
			postimageDigest,
			postimageSize,
			postimageMode,
			backupDigest,
			int64(intent.SeenFloorRevision),
			now,
			now,
		)
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		written, err = readJournalEntry(ctx, tx, id)
		return err
	})
	if err != nil {
		return JournalEntry{}, err
	}
	return written, nil
}

func (j *Journal) CompleteJournal(ctx context.Context, entry JournalEntry, observed ObservedFile) error {
	if err := validateObservedFile(observed, StageJournal); err != nil {
		return err
	}
	return j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
		current, err := readJournalEntry(ctx, tx, entry.Entry)
		if err != nil {
			return err
		}
		if current.State != JournalStatePending || current.Stage != JournalStageApplyPending {
			return classified(ErrInvalid, StageJournal, ReasonTransition)
		}
		if !observedFileMatches(current.Postimage, observed) {
			return classified(ErrInvalid, StageJournal, ReasonJournalObservation)
		}
		return transitionJournalEntry(
			ctx,
			tx,
			entry.Entry,
			JournalStatePending,
			JournalStageApplyPending,
			JournalStateApplied,
			JournalStageApplyComplete,
		)
	})
}

func (j *Journal) MarkIndeterminate(ctx context.Context, entry JournalEntry) error {
	return j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
		return transitionJournalEntry(
			ctx,
			tx,
			entry.Entry,
			JournalStatePending,
			JournalStageApplyPending,
			JournalStateIndeterminate,
			JournalStageIndeterminate,
		)
	})
}

func (j *Journal) CheckAdmission(ctx context.Context, floorRevision uint64) error {
	if err := j.checkContext(ctx, StageJournal); err != nil {
		return err
	}
	rows, err := j.db.QueryContext(
		ctx,
		"SELECT entry,state,stage,seen_floor_revision FROM journal WHERE state IN (?,?,?) ORDER BY entry",
		string(JournalStatePending),
		string(JournalStateApplied),
		string(JournalStateIndeterminate),
	)
	if err != nil {
		return storageFailure(ctx, StageJournal, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var entryValue, stateValue, stageValue, seenValue any
		if err := rows.Scan(&entryValue, &stateValue, &stageValue, &seenValue); err != nil {
			return storageFailure(ctx, StageJournal, err)
		}
		id, idOK := rawInt64(entryValue)
		seen, seenOK := rawInt64(seenValue)
		stateText, stateOK := rawText(stateValue)
		stageText, stageOK := rawText(stageValue)
		if !idOK || !seenOK || !stateOK || !stageOK || seen < 0 {
			return classified(ErrSchema, StageJournal, ReasonCorrupt)
		}
		state := JournalState(stateText)
		stage := JournalStage(stageText)
		if !journalPairLegal(state, stage) {
			return classified(ErrSchema, StageJournal, ReasonCorrupt)
		}
		blocking := state != JournalStateApplied || stage == JournalStageRollbackPending || uint64(seen) > floorRevision
		if blocking {
			return &JournalBlockedError{
				Entry:             id,
				State:             state,
				Stage:             stage,
				SeenFloorRevision: uint64(seen),
				FloorRevision:     floorRevision,
			}
		}
	}
	if err := rows.Err(); err != nil {
		return storageFailure(ctx, StageJournal, err)
	}
	return j.CheckSettingsAdmission(ctx, floorRevision)
}

func (j *Journal) ResolveInterrupted(
	ctx context.Context,
	observe func(JournalEntry) (ObservedFile, error),
) ([]JournalResolution, error) {
	if observe == nil {
		return nil, classified(ErrInvalid, StageJournal, ReasonBinding)
	}
	if err := j.checkContext(ctx, StageJournal); err != nil {
		return nil, err
	}
	entries, err := j.liveEntries(ctx)
	if err != nil {
		return nil, err
	}
	resolutions := make([]JournalResolution, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, canceled(StageJournal, err)
		}
		resolution := JournalResolution{Entry: entry.Entry, Outcome: JournalOutcomeUnobserved}
		observed, observeErr := observe(entry)
		if observeErr == nil && validateObservedFile(observed, StageJournal) == nil {
			resolution.Outcome, err = j.resolveObserved(ctx, entry, observed)
			if err != nil {
				return nil, err
			}
		}
		resolutions = append(resolutions, resolution)
	}
	return resolutions, nil
}

func (j *Journal) resolveObserved(
	ctx context.Context,
	entry JournalEntry,
	observed ObservedFile,
) (JournalOutcome, error) {
	postimage := observedFileMatches(entry.Postimage, observed)
	preimage := observedPreimageMatches(entry.Preimage, observed)
	switch entry.State {
	case JournalStatePending:
		switch {
		case postimage:
			return JournalOutcomeApplied, j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
				return transitionJournalEntry(
					ctx,
					tx,
					entry.Entry,
					JournalStatePending,
					JournalStageApplyPending,
					JournalStateApplied,
					JournalStageApplyComplete,
				)
			})
		case preimage:
			return JournalOutcomeFailed, j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
				return transitionJournalEntry(
					ctx,
					tx,
					entry.Entry,
					JournalStatePending,
					JournalStageApplyPending,
					JournalStateFailed,
					JournalStageApplyFailed,
				)
			})
		default:
			return JournalOutcomeIndeterminate, j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
				return transitionJournalEntry(
					ctx,
					tx,
					entry.Entry,
					JournalStatePending,
					JournalStageApplyPending,
					JournalStateIndeterminate,
					JournalStageIndeterminate,
				)
			})
		}
	case JournalStateIndeterminate:
		switch {
		case postimage:
			return JournalOutcomeApplied, j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
				return transitionJournalEntry(
					ctx,
					tx,
					entry.Entry,
					JournalStateIndeterminate,
					JournalStageIndeterminate,
					JournalStateApplied,
					JournalStageApplyComplete,
				)
			})
		case preimage:
			return JournalOutcomeFailed, j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
				return transitionJournalEntry(
					ctx,
					tx,
					entry.Entry,
					JournalStateIndeterminate,
					JournalStageIndeterminate,
					JournalStateFailed,
					JournalStageApplyFailed,
				)
			})
		default:
			return JournalOutcomeIndeterminate, nil
		}
	case JournalStateApplied:
		if preimage {
			return JournalOutcomeRolledBack, j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
				return transitionJournalEntry(
					ctx,
					tx,
					entry.Entry,
					JournalStateApplied,
					JournalStageRollbackPending,
					JournalStateRolledBack,
					JournalStageRollbackComplete,
				)
			})
		}
		return JournalOutcomeRollbackPending, nil
	case JournalStateFailed, JournalStateRolledBack:
		return "", classified(ErrSchema, StageJournal, ReasonCorrupt)
	default:
		return "", classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
}

func (j *Journal) BackupBytes(ctx context.Context, digest [32]byte) ([]byte, error) {
	if err := j.checkContext(ctx, StageJournal); err != nil {
		return nil, err
	}
	var sizeValue, lengthValue any
	err := j.db.QueryRowContext(ctx, "SELECT size,length(data) FROM backups WHERE digest=?", digest[:]).
		Scan(&sizeValue, &lengthValue)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, classified(ErrInvalid, StageJournal, ReasonJournalBackup)
	}
	if err != nil {
		return nil, storageFailure(ctx, StageJournal, err)
	}
	size, sizeOK := rawInt64(sizeValue)
	length, lengthOK := rawInt64(lengthValue)
	if !sizeOK || !lengthOK || size < 0 || size > journalMaxBackupBytes || length != size {
		return nil, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	var dataValue any
	if err := j.db.QueryRowContext(ctx, "SELECT data FROM backups WHERE digest=?", digest[:]).
		Scan(&dataValue); err != nil {
		return nil, storageFailure(ctx, StageJournal, err)
	}
	data, dataOK := rawBytes(dataValue)
	if !dataOK || int64(len(data)) != size {
		return nil, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	if sha256.Sum256(data) != digest {
		return nil, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	return bytes.Clone(data), nil
}

func (j *Journal) EntryCount(ctx context.Context) (int64, error) {
	if err := j.checkContext(ctx, StageJournal); err != nil {
		return 0, err
	}
	count, err := queryInt64(ctx, j.db, "SELECT count(*) FROM journal")
	if err != nil {
		return 0, queryReadError(ctx, StageJournal, err)
	}
	return count, nil
}

func (j *Journal) BeginRollback(ctx context.Context, entry JournalEntry) error {
	return j.withTx(ctx, StageJournal, func(tx *sql.Tx) error {
		return transitionJournalEntry(
			ctx,
			tx,
			entry.Entry,
			JournalStateApplied,
			JournalStageApplyComplete,
			JournalStateApplied,
			JournalStageRollbackPending,
		)
	})
}

func (j *Journal) liveEntries(ctx context.Context) ([]JournalEntry, error) {
	rows, err := j.db.QueryContext(
		ctx,
		"SELECT "+journalEntryColumns+" FROM journal WHERE state=? OR state=? OR (state=? AND stage=?) ORDER BY entry",
		string(JournalStatePending),
		string(JournalStateIndeterminate),
		string(JournalStateApplied),
		string(JournalStageRollbackPending),
	)
	if err != nil {
		return nil, storageFailure(ctx, StageJournal, err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]JournalEntry, 0)
	for rows.Next() {
		entry, err := scanJournalEntry(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, storageFailure(ctx, StageJournal, err)
	}
	return entries, nil
}

const journalEntryColumns = "entry,vault,operation,stage,state,destination_dir,destination_path,anchor_path,anchor_device,anchor_inode,preimage_digest,preimage_size,preimage_mode,postimage_digest,postimage_size,postimage_mode,backup_digest,seen_floor_revision,created,updated"

func readJournalEntry(ctx context.Context, tx *sql.Tx, entry int64) (JournalEntry, error) {
	row := tx.QueryRowContext(ctx, "SELECT "+journalEntryColumns+" FROM journal WHERE entry=?", entry)
	read, err := scanJournalEntry(row)
	if errors.Is(err, sql.ErrNoRows) {
		return JournalEntry{}, classified(ErrInvalid, StageJournal, ReasonJournalEntry)
	}
	if err != nil {
		return JournalEntry{}, err
	}
	return read, nil
}

func scanJournalEntry(source interface{ Scan(...any) error }) (JournalEntry, error) {
	var entryValue, vaultValue, operationValue, stageValue, stateValue, directoryValue, pathValue, anchorValue any
	var anchorDeviceValue, anchorInodeValue any
	var preimageDigestValue, preimageSizeValue, postimageDigestValue, postimageSizeValue, backupDigestValue any
	var preimageModeValue, postimageModeValue any
	var seenValue, createdValue, updatedValue any
	if err := source.Scan(
		&entryValue,
		&vaultValue,
		&operationValue,
		&stageValue,
		&stateValue,
		&directoryValue,
		&pathValue,
		&anchorValue,
		&anchorDeviceValue,
		&anchorInodeValue,
		&preimageDigestValue,
		&preimageSizeValue,
		&preimageModeValue,
		&postimageDigestValue,
		&postimageSizeValue,
		&postimageModeValue,
		&backupDigestValue,
		&seenValue,
		&createdValue,
		&updatedValue,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return JournalEntry{}, err
		}
		return JournalEntry{}, storageFailure(context.Background(), StageJournal, err)
	}
	id, idOK := rawInt64(entryValue)
	vault, vaultOK := rawBytes(vaultValue)
	directory, directoryOK := rawBytes(directoryValue)
	anchor, anchorOK := rawBytes(anchorValue)
	anchorDevice, anchorDeviceOK := rawInt64(anchorDeviceValue)
	anchorInode, anchorInodeOK := rawInt64(anchorInodeValue)
	path, pathOK := rawText(pathValue)
	operation, operationOK := rawText(operationValue)
	stage, stageOK := rawText(stageValue)
	state, stateOK := rawText(stateValue)
	preimageDigest, preimagePresent, preimageOK := journalStoredDigest(preimageDigestValue)
	postimageDigest, postimagePresent, postimageOK := journalStoredDigest(postimageDigestValue)
	backupDigest, backupPresent, backupOK := journalStoredDigest(backupDigestValue)
	seen, seenOK := rawInt64(seenValue)
	created, createdOK := rawInt64(createdValue)
	updated, updatedOK := rawInt64(updatedValue)
	if !idOK || !vaultOK || !directoryOK || !anchorOK || !anchorDeviceOK || !anchorInodeOK || !pathOK || !operationOK ||
		!stageOK ||
		!stateOK ||
		!preimageOK ||
		!postimageOK ||
		!backupOK ||
		!seenOK ||
		!createdOK ||
		!updatedOK {
		return JournalEntry{}, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	if len(vault) != 32 || !journalPathValid(string(directory)) || !journalPathValid(string(anchor)) ||
		anchorDevice < 0 ||
		anchorInode <= 0 ||
		!journalRelativePathValid(path) ||
		len(operation) == 0 ||
		len(operation) > journalMaxTextBytes ||
		!utf8.ValidString(operation) ||
		seen < 0 ||
		created < 0 ||
		updated < 0 {
		return JournalEntry{}, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	read := JournalEntry{
		Entry:             id,
		Operation:         operation,
		Stage:             JournalStage(stage),
		State:             JournalState(state),
		DestinationDir:    string(directory),
		DestinationPath:   path,
		Anchor:            JournalAnchor{Path: string(anchor), Device: anchorDevice, Inode: anchorInode},
		SeenFloorRevision: uint64(seen),
		Created:           created,
		Updated:           updated,
	}
	copy(read.Vault[:], vault)
	if !journalPairLegal(read.State, read.Stage) {
		return JournalEntry{}, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	if preimagePresent {
		preimageSize, sizeOK := rawInt64(preimageSizeValue)
		preimageMode, modeOK := rawInt64(preimageModeValue)
		if !sizeOK || preimageSize < 0 || !modeOK || !journalModeValid(preimageMode) {
			return JournalEntry{}, classified(ErrSchema, StageJournal, ReasonCorrupt)
		}
		read.Preimage = &ObservedFile{
			Present: true, Digest: preimageDigest, Size: uint64(preimageSize), Mode: uint32(preimageMode),
		}
	} else if preimageSizeValue != nil || preimageModeValue != nil {
		return JournalEntry{}, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	if postimagePresent {
		postimageSize, sizeOK := rawInt64(postimageSizeValue)
		postimageMode, modeOK := rawInt64(postimageModeValue)
		if !sizeOK || postimageSize < 0 || !modeOK || !journalModeValid(postimageMode) {
			return JournalEntry{}, classified(ErrSchema, StageJournal, ReasonCorrupt)
		}
		read.Postimage = ObservedFile{
			Present: true, Digest: postimageDigest, Size: uint64(postimageSize), Mode: uint32(postimageMode),
		}
	} else if postimageSizeValue != nil || postimageModeValue != nil {
		return JournalEntry{}, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	if backupPresent {
		read.BackupDigest = &backupDigest
	}
	return read, nil
}

func journalStoredDigest(value any) ([32]byte, bool, bool) {
	if value == nil {
		return [32]byte{}, false, true
	}
	data, ok := rawBytes(value)
	if !ok || len(data) != sha256.Size {
		return [32]byte{}, false, false
	}
	var digest [32]byte
	copy(digest[:], data)
	return digest, true, true
}

func transitionJournalEntry(
	ctx context.Context,
	tx *sql.Tx,
	entry int64,
	fromState JournalState,
	fromStage JournalStage,
	toState JournalState,
	toStage JournalStage,
) error {
	result, err := tx.ExecContext(
		ctx,
		"UPDATE journal SET state=?,stage=?,updated=? WHERE entry=? AND state=? AND stage=?",
		string(toState),
		string(toStage),
		time.Now().Unix(),
		entry,
		string(fromState),
		string(fromStage),
	)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return classified(ErrInvalid, StageJournal, ReasonTransition)
	}
	return nil
}

func readBackupSize(ctx context.Context, tx *sql.Tx, digest [32]byte) (int64, bool, error) {
	var sizeValue any
	err := tx.QueryRowContext(ctx, "SELECT size FROM backups WHERE digest=?", digest[:]).Scan(&sizeValue)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	size, ok := rawInt64(sizeValue)
	if !ok || size < 0 {
		return 0, false, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	return size, true, nil
}

func readBackupData(ctx context.Context, tx *sql.Tx, digest [32]byte, size int64) ([]byte, error) {
	var lengthValue any
	if err := tx.QueryRowContext(ctx, "SELECT length(data) FROM backups WHERE digest=?", digest[:]).
		Scan(&lengthValue); err != nil {
		return nil, err
	}
	length, lengthOK := rawInt64(lengthValue)
	if !lengthOK || length != size || size < 0 || size > journalMaxBackupBytes {
		return nil, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	var dataValue any
	if err := tx.QueryRowContext(ctx, "SELECT data FROM backups WHERE digest=?", digest[:]).
		Scan(&dataValue); err != nil {
		return nil, err
	}
	data, dataOK := rawBytes(dataValue)
	if !dataOK || int64(len(data)) != size {
		return nil, classified(ErrSchema, StageJournal, ReasonCorrupt)
	}
	return data, nil
}

func validateJournalIntent(intent JournalIntent) error {
	if allZero(intent.Vault[:]) {
		return classified(ErrInvalid, StageJournal, ReasonBinding)
	}
	if len(intent.Operation) == 0 || len(intent.Operation) > journalMaxTextBytes ||
		!utf8.ValidString(intent.Operation) {
		return classified(ErrInvalid, StageJournal, ReasonJournalIntent)
	}
	if !journalPathValid(intent.DestinationDir) || !journalRelativePathValid(intent.DestinationPath) {
		return classified(ErrInvalid, StageJournal, ReasonBinding)
	}
	if !journalAnchorValid(intent.Anchor) {
		return classified(ErrInvalid, StageJournal, ReasonBinding)
	}
	if err := validateObservedFile(intent.Postimage, StageJournal); err != nil {
		return err
	}
	if intent.SeenFloorRevision > uint64(math.MaxInt64) {
		return classified(ErrInvalid, StageJournal, ReasonJournalIntent)
	}
	if intent.Preimage == nil {
		if len(intent.PreimageBytes) != 0 {
			return classified(ErrInvalid, StageJournal, ReasonJournalObservation)
		}
		return nil
	}
	if !intent.Preimage.Present {
		return classified(ErrInvalid, StageJournal, ReasonJournalObservation)
	}
	if intent.Preimage.Size > uint64(journalMaxBackupBytes) {
		return classified(ErrLimit, StageJournal, ReasonCapacity)
	}
	if int64(len(intent.PreimageBytes)) != int64(intent.Preimage.Size) ||
		sha256.Sum256(intent.PreimageBytes) != intent.Preimage.Digest {
		return classified(ErrInvalid, StageJournal, ReasonJournalObservation)
	}
	return nil
}

func validateObservedFile(observed ObservedFile, stage Stage) error {
	if !observed.Present {
		if observed.Digest != ([32]byte{}) || observed.Size != 0 || observed.Mode != 0 {
			return classified(ErrInvalid, stage, ReasonJournalObservation)
		}
		return nil
	}
	if observed.Digest == ([32]byte{}) || !journalModeValid(int64(observed.Mode)) {
		return classified(ErrInvalid, stage, ReasonJournalObservation)
	}
	return nil
}

func journalModeValid(mode int64) bool {
	return mode >= 0 && mode <= 0o777
}

func observedFileMatches(expected, observed ObservedFile) bool {
	return expected.Present == observed.Present && expected.Digest == observed.Digest &&
		expected.Size == observed.Size && expected.Mode == observed.Mode
}

func observedPreimageMatches(preimage *ObservedFile, observed ObservedFile) bool {
	if preimage == nil {
		return !observed.Present
	}
	return observedFileMatches(*preimage, observed)
}

func journalPairLegal(state JournalState, stage JournalStage) bool {
	switch state {
	case JournalStatePending:
		return stage == JournalStageApplyPending
	case JournalStateApplied:
		return stage == JournalStageApplyComplete || stage == JournalStageRollbackPending
	case JournalStateFailed:
		return stage == JournalStageApplyFailed
	case JournalStateIndeterminate:
		return stage == JournalStageIndeterminate
	case JournalStateRolledBack:
		return stage == JournalStageRollbackComplete
	default:
		return false
	}
}

func journalPathValid(path string) bool {
	return path != "" && len(path) <= journalMaxPathBytes && utf8.ValidString(path) && filepath.IsAbs(path) &&
		filepath.Clean(path) == path
}

func journalAnchorValid(anchor JournalAnchor) bool {
	return journalPathValid(anchor.Path) && anchor.Device >= 0 && anchor.Inode > 0
}

func journalRelativePathValid(path string) bool {
	return path != "" && len(path) <= journalMaxPathBytes && utf8.ValidString(path) && !filepath.IsAbs(path) &&
		filepath.Clean(path) == path &&
		!strings.HasPrefix(path, "..")
}

func rawText(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case []byte:
		return string(typed), true
	default:
		return "", false
	}
}

func preflightJournalFiles(directory string) error {
	for _, name := range []string{journalLockName, journalLeaseName, journalDatabaseName, journalWalName, journalShmName} {
		if err := preflightFile(filepath.Join(directory, name)); err != nil {
			return err
		}
	}
	return nil
}

func secureJournalSidecars(directory string) error {
	for _, name := range []string{journalWalName, journalShmName} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("sidecar")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uint32(os.Geteuid()) {
			return errors.New("sidecar")
		}
		if info.Mode().Perm() != 0o600 {
			if err := os.Chmod(path, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

func prepareJournalSchema(path string) (sqliteFileInitializer, error) {
	probe, err := probeJournalSchema(path)
	if err != nil {
		return nil, err
	}
	if probe.initial {
		return func(conn *sql.Conn, rootFD int) error {
			ctx := context.Background()
			return schemaOrStorageError(ctx, StageJournalOpen, initializeJournalSchema(ctx, conn, rootFD))
		}, nil
	}
	if !probe.recognized {
		if probe.legacy {
			return nil, classified(ErrSchema, StageJournalOpen, ReasonRebuildRequired)
		}
		return nil, classified(ErrSchema, StageJournalOpen, ReasonSchema)
	}
	return func(conn *sql.Conn, _ int) error {
		ctx := context.Background()
		return schemaOrStorageError(ctx, StageJournalOpen, checkJournalSchemaVersion(ctx, conn))
	}, nil
}

type journalSchemaProbe struct {
	initial    bool
	recognized bool
	legacy     bool
}

func probeJournalSchema(path string) (journalSchemaProbe, error) {
	info, err := os.Stat(path)
	if err != nil {
		return journalSchemaProbe{}, err
	}
	if info.Size() == 0 {
		if _, walErr := os.Lstat(path + "-wal"); errors.Is(walErr, os.ErrNotExist) {
			return journalSchemaProbe{initial: true}, nil
		} else if walErr != nil {
			return journalSchemaProbe{}, walErr
		}
	}
	db, err := sql.Open("sqlite", dbDSN(path, true))
	if err != nil {
		return journalSchemaProbe{}, err
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	var appID, version int
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return journalSchemaProbe{}, err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return journalSchemaProbe{}, err
	}
	objects, definitions, err := readSchemaObjects(ctx, db)
	if err != nil {
		return journalSchemaProbe{}, err
	}
	if appID == 0 && version == 0 && len(objects) == 0 {
		return journalSchemaProbe{initial: true}, nil
	}
	recognized := appID == journalApplicationID && version == journalSchemaVersion &&
		sameObjects(objects, journalSchemaObjects) &&
		journalSchemaMatches(definitions, journalSchemaStatements)
	legacy := appID == journalApplicationID && version == journalSchema2Version &&
		sameObjects(objects, journalSchema2Objects) &&
		journalSchemaMatches(definitions, journalSchema2Statements)
	return journalSchemaProbe{recognized: recognized, legacy: legacy}, nil
}

func journalSchemaMatches(definitions map[string]string, statements []string) bool {
	for _, statement := range statements {
		if strings.TrimSpace(definitions[statementTableName(statement)]) != statement {
			return false
		}
	}
	return true
}

func initializeJournalSchema(ctx context.Context, conn *sql.Conn, rootFD int) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	rollback := true
	defer func() {
		if rollback {
			_ = tx.Rollback()
		}
	}()
	for _, statement := range journalSchemaStatements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d", journalApplicationID)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", journalSchemaVersion)); err != nil {
		return err
	}
	if err := checkJournalSchemaVersion(ctx, tx); err != nil {
		return err
	}
	if err := unix.Fsync(rootFD); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return classified(ErrStorage, StageJournalOpen, ReasonCommitUnknown)
	}
	rollback = false
	return nil
}

func checkJournalSchemaVersion(ctx context.Context, conn queryer) error {
	var appID, version int
	if err := conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if appID != journalApplicationID || version != journalSchemaVersion {
		return errSchemaMismatch
	}
	objects, definitions, err := readSchemaObjects(ctx, conn)
	if err != nil {
		return err
	}
	if !sameObjects(objects, journalSchemaObjects) {
		return errSchemaMismatch
	}
	for _, statement := range journalSchemaStatements {
		if strings.TrimSpace(definitions[statementTableName(statement)]) != statement {
			return errSchemaMismatch
		}
	}
	return nil
}

func sqliteTableAbsent(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

type bindingWire struct {
	AccountDID string                `json:"accountDid"`
	Backend    string                `json:"backend"`
	Repository string                `json:"repository"`
	Vault      []byte                `json:"vault"`
	Profile    string                `json:"profile"`
	KeyLayout  publication.KeyLayout `json:"layout,omitempty"`
}

type policyWire struct {
	Revision  string `json:"revision"`
	Identity  []byte `json:"identity"`
	OwnerOnly bool   `json:"ownerOnly"`
}

type contextWire struct {
	RepositoryRevision string      `json:"repositoryRevision"`
	RepositoryDigest   []byte      `json:"repositoryDigest"`
	Policy             *policyWire `json:"policy"`
}

type referenceWire struct {
	Key      string `json:"key"`
	CID      []byte `json:"cid"`
	Sequence uint64 `json:"sequence"`
}

type floorCoreWire struct {
	Version           uint32               `json:"version"`
	DatabaseID        []byte               `json:"databaseId"`
	Revision          uint64               `json:"revision"`
	Generation        uint64               `json:"generation"`
	Provenance        string               `json:"provenance"`
	AnchorCID         []byte               `json:"anchorCid"`
	Binding           bindingWire          `json:"binding"`
	SuppliedContext   contextWire          `json:"suppliedContext"`
	Head              []byte               `json:"head"`
	SnapshotKey       string               `json:"snapshotKey"`
	Sequence          uint64               `json:"sequence"`
	PublicationID     []byte               `json:"publicationId"`
	RecordCID         []byte               `json:"recordCid"`
	Segments          []segmentSummaryWire `json:"segments"`
	ObservationDigest []byte               `json:"observationDigest"`
}

type floorWire struct {
	Version             uint32               `json:"version"`
	DatabaseID          []byte               `json:"databaseId"`
	Revision            uint64               `json:"revision"`
	Generation          uint64               `json:"generation"`
	Provenance          string               `json:"provenance"`
	AnchorCID           []byte               `json:"anchorCid"`
	Binding             bindingWire          `json:"binding"`
	SuppliedContext     contextWire          `json:"suppliedContext"`
	Head                []byte               `json:"head"`
	SnapshotKey         string               `json:"snapshotKey"`
	Sequence            uint64               `json:"sequence"`
	PublicationID       []byte               `json:"publicationId"`
	RecordCID           []byte               `json:"recordCid"`
	Segments            []segmentSummaryWire `json:"segments"`
	ObservationDigest   []byte               `json:"observationDigest"`
	AcceptedEventDigest []byte               `json:"acceptedEventDigest"`
}

type observationWire struct {
	Version           uint32      `json:"version"`
	Origin            bindingWire `json:"origin"`
	SuppliedContext   contextWire `json:"suppliedContext"`
	Head              []byte      `json:"head"`
	SuppliedSetDigest []byte      `json:"suppliedSetDigest"`
}

type eventBodyWire struct {
	Version           uint32          `json:"version"`
	Mode              string          `json:"mode"`
	Reason            string          `json:"reason"`
	OldFloor          *floorWire      `json:"oldFloor"`
	NewFloor          floorCoreWire   `json:"newFloor"`
	Trace             []referenceWire `json:"trace"`
	Stop              string          `json:"stop"`
	ObservationDigest []byte          `json:"observationDigest"`
	SuppliedSetDigest []byte          `json:"suppliedSetDigest"`
}

type limitsWire struct {
	SuppliedSnapshotCount uint32 `json:"suppliedSnapshotCount"`
	SuppliedTotalBytes    uint64 `json:"suppliedTotalBytes"`
	SuppliedContextBytes  uint32 `json:"suppliedContextBytes"`
	MaxLineageLinks       uint32 `json:"maxLineageLinks"`
	CacheRecordCount      uint32 `json:"cacheRecordCount"`
	CacheObservationCount uint32 `json:"cacheObservationCount"`
	CacheLogicalBytes     uint64 `json:"cacheLogicalBytes"`
	AcceptedRecordCount   uint32 `json:"acceptedRecordCount"`
	AcceptedEventCount    uint32 `json:"acceptedEventCount"`
	AcceptedLogicalBytes  uint64 `json:"acceptedLogicalBytes"`
	HistoryPageEvents     uint32 `json:"historyPageEvents"`
	HistoryEvidenceBytes  uint64 `json:"historyEvidenceBytes"`
}

type attemptLimitsWire struct {
	ActiveAttempts       uint32 `json:"activeAttempts"`
	HistoricalAttempts   uint32 `json:"historicalAttempts"`
	RetainedPublications uint32 `json:"retainedPublications"`
	ManagedObjects       uint32 `json:"managedObjects"`
	CustodyBytes         uint64 `json:"custodyBytes"`
	MetadataBytes        uint64 `json:"metadataBytes"`
	EvidenceBytes        uint64 `json:"evidenceBytes"`
	EvidenceSlotBytes    uint64 `json:"evidenceSlotBytes"`
	LifecycleEvents      uint32 `json:"lifecycleEvents"`
	EventBytes           uint64 `json:"eventBytes"`
	CoreBytes            uint64 `json:"coreBytes"`
	HistoryPageEntries   uint32 `json:"historyPageEntries"`
	HistoryPageBytes     uint64 `json:"historyPageBytes"`
}

type stateTokenWire struct {
	Version    uint32      `json:"version"`
	DatabaseID []byte      `json:"databaseId"`
	Revision   uint64      `json:"revision"`
	Generation uint64      `json:"generation"`
	Binding    bindingWire `json:"binding"`
	Limits     limitsWire  `json:"limits"`
	Floor      *floorWire  `json:"floor"`
}

type confirmationWire struct {
	Version           uint32          `json:"version"`
	DatabaseID        []byte          `json:"databaseId"`
	Binding           bindingWire     `json:"binding"`
	Mode              string          `json:"mode"`
	OldFloor          *floorWire      `json:"oldFloor"`
	StateToken        []byte          `json:"stateToken"`
	ObservationDigest []byte          `json:"observationDigest"`
	Trace             []referenceWire `json:"trace"`
	Stop              string          `json:"stop"`
	Reason            string          `json:"reason"`
	Warning           string          `json:"warning"`
}

func canonicalJSON(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	result := out.Bytes()
	if len(result) == 0 || result[len(result)-1] != '\n' {
		return nil, errors.New("encoding failure")
	}
	return bytes.Clone(result[:len(result)-1]), nil
}

func strictJSON(encoded []byte, target any) error {
	if !utf8.Valid(encoded) || len(encoded) == 0 {
		return errors.New("invalid encoding")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errors.New("invalid encoding")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("invalid encoding")
	}
	canonical, err := canonicalJSON(target)
	if err != nil || !bytes.Equal(encoded, canonical) {
		return errors.New("noncanonical encoding")
	}
	return nil
}

func bindingToWire(binding Binding) bindingWire {
	return bindingWire{
		AccountDID: binding.AccountDID,
		Backend:    string(binding.Backend),
		Repository: binding.Repository,
		Vault:      bytes.Clone(binding.Vault[:]),
		Profile:    storageProfile,
		KeyLayout:  binding.KeyLayout,
	}
}

func bindingFromWire(w bindingWire) (Binding, error) {
	if len(w.Vault) != 32 || w.Profile != storageProfile || !validText(w.AccountDID) || !validText(w.Backend) ||
		!validText(w.Repository) || !w.KeyLayout.Valid() {
		return Binding{}, errors.New("invalid binding")
	}
	var binding Binding
	binding.AccountDID = w.AccountDID
	binding.Backend = Backend(w.Backend)
	binding.Repository = w.Repository
	binding.KeyLayout = w.KeyLayout
	copy(binding.Vault[:], w.Vault)
	return binding, nil
}

func contextToWire(context SuppliedContext) contextWire {
	wire := contextWire{
		RepositoryRevision: context.RepositoryRevision,
		RepositoryDigest:   bytes.Clone(context.RepositoryDigest),
		Policy:             nil,
	}
	if context.Policy != nil {
		wire.Policy = &policyWire{
			Revision:  context.Policy.Revision,
			Identity:  bytes.Clone(context.Policy.Identity),
			OwnerOnly: context.Policy.OwnerOnly,
		}
	}
	return wire
}

func contextFromWire(w contextWire) (SuppliedContext, error) {
	context := SuppliedContext{
		RepositoryRevision: w.RepositoryRevision,
		RepositoryDigest:   bytes.Clone(w.RepositoryDigest),
	}
	if w.Policy != nil {
		context.Policy = &Policy{
			Revision:  w.Policy.Revision,
			Identity:  bytes.Clone(w.Policy.Identity),
			OwnerOnly: w.Policy.OwnerOnly,
		}
	}
	if !validContextText(context) {
		return SuppliedContext{}, errors.New("invalid context")
	}
	return context, nil
}

func referenceToWire(ref RecordReference) referenceWire {
	return referenceWire{Key: ref.Key, CID: bytes.Clone(ref.CID), Sequence: ref.Sequence}
}

func referencesToWire(refs []RecordReference) []referenceWire {
	out := make([]referenceWire, 0, len(refs))
	for _, ref := range refs {
		out = append(out, referenceToWire(ref))
	}
	return out
}

func floorCoreToWire(f Floor) floorCoreWire {
	return floorCoreWire{
		Version:           floorWireVersion(f),
		DatabaseID:        bytes.Clone(f.DatabaseID[:]),
		Revision:          f.Revision,
		Generation:        f.Generation,
		Provenance:        string(f.Provenance),
		AnchorCID:         bytes.Clone(f.AnchorCID),
		Binding:           bindingToWire(f.Binding),
		SuppliedContext:   contextToWire(f.SuppliedContext),
		Head:              bytes.Clone(f.Head),
		SnapshotKey:       f.SnapshotKey,
		Sequence:          f.Sequence,
		PublicationID:     bytes.Clone(f.PublicationID[:]),
		RecordCID:         bytes.Clone(f.RecordCID),
		Segments:          segmentSummariesToWire(f.Segments),
		ObservationDigest: bytes.Clone(f.ObservationDigest[:]),
	}
}

func floorWireVersion(Floor) uint32 { return 3 }

func floorToWire(f Floor) floorWire {
	core := floorCoreToWire(f)
	return floorWire{
		Version:             core.Version,
		DatabaseID:          core.DatabaseID,
		Revision:            core.Revision,
		Generation:          core.Generation,
		Provenance:          core.Provenance,
		AnchorCID:           core.AnchorCID,
		Binding:             core.Binding,
		SuppliedContext:     core.SuppliedContext,
		Head:                core.Head,
		SnapshotKey:         core.SnapshotKey,
		Sequence:            core.Sequence,
		PublicationID:       core.PublicationID,
		RecordCID:           core.RecordCID,
		Segments:            core.Segments,
		ObservationDigest:   core.ObservationDigest,
		AcceptedEventDigest: bytes.Clone(f.AcceptedEventDigest[:]),
	}
}

func floorFromWire(w floorWire) (Floor, error) {
	core := floorCoreWire{
		Version:           w.Version,
		DatabaseID:        w.DatabaseID,
		Revision:          w.Revision,
		Generation:        w.Generation,
		Provenance:        w.Provenance,
		AnchorCID:         w.AnchorCID,
		Binding:           w.Binding,
		SuppliedContext:   w.SuppliedContext,
		Head:              w.Head,
		SnapshotKey:       w.SnapshotKey,
		Sequence:          w.Sequence,
		PublicationID:     w.PublicationID,
		RecordCID:         w.RecordCID,
		Segments:          w.Segments,
		ObservationDigest: w.ObservationDigest,
	}
	floor, err := floorCoreFromWire(core)
	if err != nil || len(w.AcceptedEventDigest) != 32 {
		return Floor{}, errors.New("invalid floor")
	}
	copy(floor.AcceptedEventDigest[:], w.AcceptedEventDigest)
	return floor, nil
}

func floorCoreFromWire(w floorCoreWire) (Floor, error) {
	binding, err := bindingFromWire(w.Binding)
	if err != nil || len(w.DatabaseID) != 32 || len(w.PublicationID) != 16 ||
		len(w.ObservationDigest) != 32 ||
		len(w.AnchorCID) == 0 ||
		len(w.RecordCID) == 0 ||
		len(w.Head) == 0 ||
		!validText(w.SnapshotKey) ||
		!validText(w.Provenance) {
		return Floor{}, errors.New("invalid floor")
	}
	if w.Version != 3 {
		return Floor{}, errors.New("invalid floor")
	}
	segments, err := segmentSummariesFromWire(w.Segments)
	if err != nil {
		return Floor{}, errors.New("invalid floor")
	}
	context, err := contextFromWire(w.SuppliedContext)
	if err != nil {
		return Floor{}, errors.New("invalid floor")
	}
	var floor Floor
	copy(floor.DatabaseID[:], w.DatabaseID)
	copy(floor.PublicationID[:], w.PublicationID)
	copy(floor.ObservationDigest[:], w.ObservationDigest)
	floor.Revision = w.Revision
	floor.Generation = w.Generation
	floor.Provenance = Provenance(w.Provenance)
	floor.AnchorCID = bytes.Clone(w.AnchorCID)
	floor.Binding = binding
	floor.SuppliedContext = context
	floor.Head = bytes.Clone(w.Head)
	floor.SnapshotKey = w.SnapshotKey
	floor.Sequence = w.Sequence
	floor.RecordCID = bytes.Clone(w.RecordCID)
	floor.Segments = segments
	return floor, nil
}

func encodeFloor(f Floor) ([]byte, error) { return canonicalJSON(floorToWire(f)) }

func decodeFloor(encoded []byte) (Floor, error) {
	var wire floorWire
	if err := strictJSON(encoded, &wire); err != nil {
		return Floor{}, err
	}
	return floorFromWire(wire)
}

func encodeBinding(binding Binding) ([]byte, error) { return canonicalJSON(bindingToWire(binding)) }
func encodeLimits(limits Limits) ([]byte, error)    { return canonicalJSON(limitsToWire(limits)) }
func encodeAttemptLimits(limits AttemptLimits) ([]byte, error) {
	return canonicalJSON(
		attemptLimitsWire(limits),
	)
}

func limitsToWire(l Limits) limitsWire {
	return limitsWire(l)
}

func makeSetDigest(blocks []SnapshotBlock) [32]byte {
	h := sha256.New()
	h.Write([]byte("systems.lamb.dottie.local-record-set.v1\x00"))
	var number [4]byte
	binary.BigEndian.PutUint32(number[:], uint32(len(blocks)))
	h.Write(number[:])
	for _, block := range blocks {
		h.Write([]byte(block.Key))
		binary.BigEndian.PutUint32(number[:], uint32(len(block.Raw)))
		h.Write(number[:])
		h.Write(block.Raw)
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func makeObservationDigest(origin Binding, context SuppliedContext, head []byte, setDigest [32]byte) ([32]byte, error) {
	wire := observationWire{
		Version:           1,
		Origin:            bindingToWire(origin),
		SuppliedContext:   contextToWire(context),
		Head:              bytes.Clone(head),
		SuppliedSetDigest: bytes.Clone(setDigest[:]),
	}
	encoded, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.local-observation.v1", encoded), nil
}

func makeStateToken(
	dbid [32]byte,
	revision, generation uint64,
	binding Binding,
	limits Limits,
	floor *Floor,
) ([32]byte, error) {
	wire := stateTokenWire{
		Version:    1,
		DatabaseID: bytes.Clone(dbid[:]),
		Revision:   revision,
		Generation: generation,
		Binding:    bindingToWire(binding),
		Limits:     limitsToWire(limits),
		Floor:      nil,
	}
	if floor != nil {
		encoded := floorToWire(*floor)
		wire.Floor = &encoded
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.local-publication-state.v1", body), nil
}

func makeEventBody(
	mode Mode,
	reason Reason,
	old *Floor,
	next Floor,
	trace []RecordReference,
	stop string,
	observationDigest, setDigest [32]byte,
) ([]byte, error) {
	var oldWire *floorWire
	if old != nil {
		wire := floorToWire(*old)
		oldWire = &wire
	}
	wire := eventBodyWire{
		Version:           1,
		Mode:              string(mode),
		Reason:            string(reason),
		OldFloor:          oldWire,
		NewFloor:          floorCoreToWire(next),
		Trace:             referencesToWire(trace),
		Stop:              stop,
		ObservationDigest: bytes.Clone(observationDigest[:]),
		SuppliedSetDigest: bytes.Clone(setDigest[:]),
	}
	return canonicalJSON(wire)
}

func makeConfirmation(
	dbid [32]byte,
	binding Binding,
	mode Mode,
	old *Floor,
	token, observationDigest [32]byte,
	trace []RecordReference,
	stop string,
	reason Reason,
	warning string,
) ([32]byte, error) {
	var oldWire *floorWire
	if old != nil {
		wire := floorToWire(*old)
		oldWire = &wire
	}
	wire := confirmationWire{
		Version:           1,
		DatabaseID:        bytes.Clone(dbid[:]),
		Binding:           bindingToWire(binding),
		Mode:              string(mode),
		OldFloor:          oldWire,
		StateToken:        bytes.Clone(token[:]),
		ObservationDigest: bytes.Clone(observationDigest[:]),
		Trace:             referencesToWire(trace),
		Stop:              stop,
		Reason:            string(reason),
		Warning:           warning,
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.local-publication-consent.v1", body), nil
}

func domainHash(domain string, body []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(body)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func validText(value string) bool { return utf8.ValidString(value) }

func validContextText(context SuppliedContext) bool {
	if !validText(context.RepositoryRevision) {
		return false
	}
	return context.Policy == nil || validText(context.Policy.Revision)
}

func validateBinding(binding Binding) error {
	if !utf8.ValidString(binding.AccountDID) || len(binding.AccountDID) == 0 || len(binding.AccountDID) > 2048 {
		return errors.New("binding")
	}
	did, err := syntax.ParseDID(binding.AccountDID)
	if err != nil || did.String() != binding.AccountDID || allZero(binding.Vault[:]) ||
		!binding.KeyLayout.Valid() {
		return errors.New("binding")
	}
	switch binding.Backend {
	case BackendPublicRepo:
		if len(binding.Repository) > 8192 || binding.Repository != "at://"+binding.AccountDID {
			return errors.New("binding")
		}
	case BackendSpaces:
		if binding.KeyLayout != publication.KeyLayoutOriginal {
			return errors.New("binding")
		}
		if len(binding.Repository) > 8192 || !utf8.ValidString(binding.Repository) {
			return errors.New("binding")
		}
		uri, parseErr := syntax.ParseATURI(binding.Repository)
		if parseErr != nil || uri.String() != binding.Repository || string(uri.Authority()) != binding.AccountDID ||
			uri.Collection() == "" ||
			uri.RecordKey() == "" ||
			uri.Normalize().String() != binding.Repository {
			return errors.New("binding")
		}
	default:
		return errors.New("binding")
	}
	return nil
}

func validateAttemptLimits(limits AttemptLimits) error {
	defaults := DefaultAttemptLimits()
	values := []uint64{
		uint64(limits.ActiveAttempts),
		uint64(limits.HistoricalAttempts),
		uint64(limits.RetainedPublications),
		uint64(limits.ManagedObjects),
		limits.CustodyBytes,
		limits.MetadataBytes,
		limits.EvidenceBytes,
		limits.EvidenceSlotBytes,
		uint64(limits.LifecycleEvents),
		limits.EventBytes,
		limits.CoreBytes,
		uint64(limits.HistoryPageEntries),
		limits.HistoryPageBytes,
	}
	ceilings := []uint64{
		uint64(defaults.ActiveAttempts),
		uint64(defaults.HistoricalAttempts),
		uint64(defaults.RetainedPublications),
		uint64(defaults.ManagedObjects),
		defaults.CustodyBytes,
		defaults.MetadataBytes,
		defaults.EvidenceBytes,
		defaults.EvidenceSlotBytes,
		uint64(defaults.LifecycleEvents),
		defaults.EventBytes,
		defaults.CoreBytes,
		uint64(defaults.HistoryPageEntries),
		defaults.HistoryPageBytes,
	}
	for index, value := range values {
		if value == 0 || value > ceilings[index] || value > math.MaxInt64 {
			return errors.New("attempt limits")
		}
	}
	return nil
}

func validateLimits(limits Limits) error {
	defaults := DefaultLimits()
	values := []uint64{
		uint64(limits.SuppliedSnapshotCount),
		limits.SuppliedTotalBytes,
		uint64(limits.SuppliedContextBytes),
		uint64(limits.MaxLineageLinks),
		uint64(limits.CacheRecordCount),
		uint64(limits.CacheObservationCount),
		limits.CacheLogicalBytes,
		uint64(limits.AcceptedRecordCount),
		uint64(limits.AcceptedEventCount),
		limits.AcceptedLogicalBytes,
		uint64(limits.HistoryPageEvents),
		limits.HistoryEvidenceBytes,
	}
	ceilings := []uint64{
		uint64(defaults.SuppliedSnapshotCount),
		defaults.SuppliedTotalBytes,
		uint64(defaults.SuppliedContextBytes),
		uint64(defaults.MaxLineageLinks),
		uint64(defaults.CacheRecordCount),
		uint64(defaults.CacheObservationCount),
		defaults.CacheLogicalBytes,
		uint64(defaults.AcceptedRecordCount),
		uint64(defaults.AcceptedEventCount),
		defaults.AcceptedLogicalBytes,
		uint64(defaults.HistoryPageEvents),
		defaults.HistoryEvidenceBytes,
	}
	for index, value := range values {
		if value == 0 || value > ceilings[index] || value > math.MaxInt64 {
			return errors.New("limits")
		}
	}
	return nil
}

func validateContext(context SuppliedContext, binding Binding, limits Limits) error {
	if !utf8.ValidString(context.RepositoryRevision) || len(context.RepositoryRevision) == 0 ||
		len(context.RepositoryDigest) == 0 {
		return errors.New("context")
	}
	if len(context.RepositoryRevision) > 1024 || len(context.RepositoryDigest) > 128 {
		return errContextLimit
	}
	if binding.Backend == BackendSpaces {
		if context.Policy == nil || !context.Policy.OwnerOnly || !utf8.ValidString(context.Policy.Revision) ||
			len(context.Policy.Revision) == 0 ||
			len(context.Policy.Identity) == 0 {
			return errors.New("context")
		}
		if len(context.Policy.Revision) > 1024 || len(context.Policy.Identity) > 128 {
			return errContextLimit
		}
	} else if context.Policy != nil {
		return errors.New("context")
	}
	encoded, err := canonicalJSON(contextToWire(context))
	if err != nil {
		return errors.New("context")
	}
	if len(encoded) > int(limits.SuppliedContextBytes) {
		return errContextLimit
	}
	return nil
}

func summaryOfSegment(segment publication.SnapshotSegment) SegmentSummary {
	return summariesOfRecord([]publication.SnapshotSegment{segment})[0]
}

var errContextLimit = errors.New("context limit")
