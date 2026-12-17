package publicationstate

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/platform"
)

var errSQLiteCloseFailed = errors.New("sqlite file close")

type sqliteFile struct {
	mu      sync.Mutex
	rootFD  int
	lock    *platform.Lock
	db      *sql.DB
	conn    *sql.Conn
	created bool
	closed  bool
}

type sqliteFileConfig struct {
	stage        Stage
	lockName     string
	databaseName string
	preflight    func(string) error
	probe        func(string) (schemaProbe, error)
	validate     func(schemaProbe) error
	initialize   func(*sql.Conn, int, schemaProbe) error
}

type sqliteFileHooks struct {
	fault func(int, *sqliteFile) error
}

func openSQLiteFile(directory string, config sqliteFileConfig, hooks *sqliteFileHooks) (*sqliteFile, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, classified(ErrInvalid, config.stage, ReasonBinding)
	}
	if err := checkPrivateDirectory(directory); err != nil {
		return nil, classified(ErrInvalid, config.stage, ReasonBinding)
	}
	rootFD := -1
	var lock *platform.Lock
	var db *sql.DB
	var conn *sql.Conn
	transferred := false
	defer func() {
		if transferred {
			return
		}
		if conn != nil {
			_ = conn.Close()
		}
		if db != nil {
			_ = db.Close()
		}
		if lock != nil {
			_ = lock.Close()
		}
		if rootFD >= 0 {
			_ = unix.Close(rootFD)
		}
	}()
	var err error
	rootFD, err = openStoreRoot(directory)
	if err != nil {
		return nil, classified(ErrInvalid, config.stage, ReasonBinding)
	}
	if err := fireSQLiteFileFault(hooks, openRootAcquiredFault, &sqliteFile{rootFD: rootFD}); err != nil {
		return nil, storageFailure(context.Background(), config.stage, err)
	}
	if err := config.preflight(directory); err != nil {
		return nil, classified(ErrInvalid, config.stage, ReasonBinding)
	}
	lock, err = platform.LockFile(filepath.Join(directory, config.lockName))
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, classified(ErrLocked, config.stage, ReasonLocked)
		}
		return nil, classified(ErrStorage, config.stage, ReasonIO)
	}
	if err := fireSQLiteFileFault(hooks, openLockAcquiredFault, &sqliteFile{rootFD: rootFD, lock: lock}); err != nil {
		return nil, storageFailure(context.Background(), config.stage, err)
	}
	if err := config.preflight(directory); err != nil {
		return nil, classified(ErrInvalid, config.stage, ReasonBinding)
	}
	dbPath := filepath.Join(directory, config.databaseName)
	createdDB, err := createDatabaseFile(dbPath)
	if err != nil {
		return nil, classified(ErrStorage, config.stage, ReasonIO)
	}
	if createdDB {
		if err := unix.Fsync(rootFD); err != nil {
			return nil, classified(ErrStorage, config.stage, ReasonIO)
		}
	}
	probe, err := config.probe(dbPath)
	if err != nil {
		if _, ok := errors.AsType[*Error](err); ok {
			return nil, err
		}
		return nil, storageFailure(context.Background(), config.stage, err)
	}
	if err := config.validate(probe); err != nil {
		return nil, err
	}
	db, err = sql.Open("sqlite", dbDSN(dbPath, false))
	if err != nil {
		return nil, classified(ErrStorage, config.stage, ReasonIO)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	conn, err = db.Conn(context.Background())
	if err != nil {
		return nil, classified(ErrStorage, config.stage, ReasonIO)
	}
	if err := fireSQLiteFileFault(
		hooks,
		openConnectionAcquiredFault,
		&sqliteFile{rootFD: rootFD, lock: lock, db: db, conn: conn},
	); err != nil {
		return nil, storageFailure(context.Background(), config.stage, err)
	}
	if err := configureConnection(context.Background(), conn); err != nil {
		return nil, classified(ErrStorage, config.stage, ReasonIO)
	}
	if err := config.initialize(conn, rootFD, probe); err != nil {
		return nil, schemaOrStorageError(context.Background(), config.stage, err)
	}
	transferred = true
	return &sqliteFile{
		rootFD:  rootFD,
		lock:    lock,
		db:      db,
		conn:    conn,
		created: createdDB,
	}, nil
}

func fireSQLiteFileFault(hooks *sqliteFileHooks, stage int, file *sqliteFile) error {
	if hooks == nil || hooks.fault == nil {
		return nil
	}
	return hooks.fault(stage, file)
}

func (f *sqliteFile) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return f.conn.QueryContext(ctx, query, args...)
}

func (f *sqliteFile) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return f.conn.QueryRowContext(ctx, query, args...)
}

func (f *sqliteFile) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f.conn.ExecContext(ctx, query, args...)
}

func (f *sqliteFile) RootFD() int {
	return f.rootFD
}

func (f *sqliteFile) Created() bool {
	return f.created
}

func (f *sqliteFile) SyncRoot() error {
	return unix.Fsync(f.rootFD)
}

func (f *sqliteFile) CheckContext(ctx context.Context, stage Stage) error {
	if err := ctx.Err(); err != nil {
		return canceled(stage, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return classified(ErrClosed, stage, ReasonClosed)
	}
	return nil
}

func (f *sqliteFile) WithTx(ctx context.Context, stage Stage, fn func(*sql.Tx) error) error {
	return f.withTx(ctx, stage, fn, nil, nil)
}

func (f *sqliteFile) withTx(
	ctx context.Context,
	stage Stage,
	fn func(*sql.Tx) error,
	beforeCommit func() error,
	commit func(*sql.Tx) error,
) error {
	if err := f.CheckContext(ctx, stage); err != nil {
		return err
	}
	tx, err := f.conn.BeginTx(ctx, nil)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return canceled(stage, ctxErr)
		}
		if _, ok := errors.AsType[*Error](err); ok {
			return err
		}
		return storageFailure(ctx, stage, err)
	}
	if err := ctx.Err(); err != nil {
		_ = tx.Rollback()
		return canceled(stage, err)
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			_ = tx.Rollback()
			return storageFailure(ctx, stage, err)
		}
	}
	if commit == nil {
		commit = func(tx *sql.Tx) error { return tx.Commit() }
	}
	if err := commit(tx); err != nil {
		_ = tx.Rollback()
		return classified(ErrStorage, stage, ReasonCommitUnknown)
	}
	return nil
}

func (f *sqliteFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	var failed bool
	if f.conn != nil && f.conn.Close() != nil {
		failed = true
	}
	if f.db != nil && f.db.Close() != nil {
		failed = true
	}
	if f.lock != nil && f.lock.Close() != nil {
		failed = true
	}
	if f.rootFD >= 0 && unix.Close(f.rootFD) != nil {
		failed = true
	}
	f.rootFD = -1
	if failed {
		return errSQLiteCloseFailed
	}
	return nil
}
