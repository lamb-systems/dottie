package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	_ "modernc.org/sqlite" // registers the sqlite driver with database/sql

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
)

type Store struct {
	mu       sync.Mutex
	db       *sql.DB
	conn     *sql.Conn
	lock     *platform.Lock
	stateDir string
	closed   bool
}

func Open(paths platform.Paths) (*Store, error) {
	return openWithMigrations(paths, embeddedMigrations)
}

func openWithMigrations(paths platform.Paths, migrationFS fs.FS) (*Store, error) {
	stateDir := paths.AppStateDir()
	if !filepath.IsAbs(stateDir) {
		return nil, errors.New("state directory must be absolute")
	}
	if err := ensurePrivateDirectory(stateDir); err != nil {
		return nil, fmt.Errorf("secure state directory: %w", err)
	}
	lock, err := platform.LockFile(filepath.Join(stateDir, "state.db.lock"))
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: %w", ErrStateLocked, err)
		}
		return nil, fmt.Errorf("open state lock: %w", err)
	}
	failed := true
	defer func() {
		if failed {
			_ = lock.Close()
		}
	}()
	dbPath := filepath.Join(stateDir, "state.db")
	if err := prepareDatabaseFile(dbPath); err != nil {
		return nil, fmt.Errorf("secure state database: %w", err)
	}
	dsn := (&url.URL{Scheme: "file", Path: dbPath}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open state database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	conn, err := db.Conn(context.Background())
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect state database: %w", err)
	}
	cleanupDB := func() {
		_ = conn.Close()
		_ = db.Close()
	}
	if err := ensureSupportedSchema(context.Background(), conn, migrationFS); err != nil {
		cleanupDB()
		return nil, err
	}
	if err := setPragmas(context.Background(), conn); err != nil {
		cleanupDB()
		return nil, fmt.Errorf("configure state database: %w", err)
	}
	if err := migrate(context.Background(), conn, migrationFS); err != nil {
		cleanupDB()
		return nil, err
	}
	store := &Store{db: db, conn: conn, lock: lock, stateDir: stateDir}
	if err := store.secureSidecars(); err != nil {
		cleanupDB()
		return nil, err
	}
	failed = false
	return store, nil
}

func setPragmas(ctx context.Context, conn *sql.Conn) error {
	var journal string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&journal); err != nil {
		return err
	}
	if !strings.EqualFold(journal, "wal") {
		return fmt.Errorf("SQLite selected journal mode %q instead of WAL", journal)
	}
	for _, pragma := range []string{"PRAGMA synchronous = FULL", "PRAGMA foreign_keys = ON", "PRAGMA busy_timeout = 5000"} {
		if _, err := conn.ExecContext(ctx, pragma); err != nil {
			return err
		}
	}
	return nil
}

func prepareDatabaseFile(path string) error {
	info, inspectErr := os.Lstat(path)
	if inspectErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("state database path is not a regular file")
	}
	if inspectErr != nil && !errors.Is(inspectErr, os.ErrNotExist) {
		return inspectErr
	}
	fd, err := syscall.Open(
		path,
		syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,
		0o600,
	)
	if errors.Is(err, syscall.EEXIST) {
		fd, err = syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	}
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	info, statErr := file.Stat()
	if statErr != nil {
		_ = file.Close()
		return statErr
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return errors.New("state database path is not a regular file")
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func ensurePrivateDirectory(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("directory path must be absolute")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("directory path is not a real directory")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("directory is not owned by the current user")
	}
	if info.Mode().Perm() != 0o700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var result error
	if s.conn != nil {
		result = errors.Join(result, s.conn.Close())
	}
	if s.db != nil {
		result = errors.Join(result, s.db.Close())
	}
	if s.lock != nil {
		result = errors.Join(result, s.lock.Close())
	}
	return result
}

func (s *Store) SchemaVersion() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureOpen(); err != nil {
		return 0, err
	}
	return currentSchemaVersion(context.Background(), s.conn)
}

func (s *Store) PutVaultSelection(ctx context.Context, selection VaultSelection) error {
	if selection.Vault == ([32]byte{}) || selection.RecordedAt < 0 ||
		validateID(selection.DeviceID, "device id") != nil ||
		len(selection.DeviceID) > MaxDeviceIDBytes {
		return errors.New("invalid vault selection")
	}
	if err := validateVaultSelectionAlias(selection); err != nil {
		return err
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var exists int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM vault_selections WHERE vault = ? AND device_id = ?", selection.Vault[:], selection.DeviceID).
			Scan(&exists)
		if err == nil {
			return ErrVaultSelectionExists
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if selection.Alias != "" {
			err = tx.QueryRowContext(
				ctx,
				"SELECT 1 FROM vault_selections WHERE account_did = ? AND alias = ?",
				selection.AccountDID,
				selection.Alias,
			).Scan(&exists)
			if err == nil {
				return ErrVaultSelectionAliasExists
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		_, err = tx.ExecContext(
			ctx,
			"INSERT INTO vault_selections(vault, device_id, recorded_at, alias, account_did) VALUES (?, ?, ?, ?, ?)",
			selection.Vault[:],
			selection.DeviceID,
			selection.RecordedAt,
			nullableVaultSelectionValue(selection.Alias),
			nullableVaultSelectionValue(selection.AccountDID),
		)
		return err
	})
}

func validateVaultSelectionAlias(selection VaultSelection) error {
	if selection.Alias == "" {
		return nil
	}
	if err := validateID(selection.AccountDID, "account did"); err != nil {
		return ErrVaultSelectionAliasUnscoped
	}
	if len(selection.AccountDID) > MaxAccountDIDBytes {
		return errors.New("invalid vault selection")
	}
	if err := publication.ValidateAlias(selection.Alias); err != nil {
		return errors.New("invalid vault selection alias")
	}
	return nil
}

func nullableVaultSelectionValue(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (s *Store) VaultSelections(ctx context.Context) ([]VaultSelection, error) {
	return s.readVaultSelections(ctx, 0)
}

func (s *Store) VaultSelectionsBounded(ctx context.Context, maxSelections int) ([]VaultSelection, error) {
	if maxSelections < 1 || maxSelections > MaxVaultSelections {
		return nil, errors.New("invalid vault selection bound")
	}
	return s.readVaultSelections(ctx, maxSelections)
}

func (s *Store) readVaultSelections(ctx context.Context, maxSelections int) ([]VaultSelection, error) {
	selections := make([]VaultSelection, 0)
	err := s.query(ctx, func(conn *sql.Conn) error {
		query := "SELECT vault, device_id, recorded_at, alias, account_did FROM vault_selections " +
			"ORDER BY vault, device_id"
		var rows *sql.Rows
		var err error
		if maxSelections > 0 {
			rows, err = conn.QueryContext(ctx, query+" LIMIT ?", maxSelections+1)
		} else {
			rows, err = conn.QueryContext(ctx, query)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var selection VaultSelection
			var vaultID []byte
			var alias, accountDID sql.NullString
			if err := rows.Scan(
				&vaultID,
				&selection.DeviceID,
				&selection.RecordedAt,
				&alias,
				&accountDID,
			); err != nil {
				return err
			}
			selection.Alias = alias.String
			selection.AccountDID = accountDID.String
			if len(vaultID) != len(selection.Vault) || selection.RecordedAt < 0 ||
				validateID(selection.DeviceID, "device id") != nil ||
				len(selection.DeviceID) > MaxDeviceIDBytes ||
				validateVaultSelectionAlias(selection) != nil {
				return errors.New("stored vault selection is malformed")
			}
			copy(selection.Vault[:], vaultID)
			selections = append(selections, selection)
			if maxSelections > 0 && len(selections) > maxSelections {
				return errors.New("vault selection limit exceeded")
			}
		}
		return rows.Err()
	})
	return selections, err
}

func (s *Store) withTx(ctx context.Context, operation func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureOpen(); err != nil {
		return err
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := operation(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.secureSidecars()
}

func (s *Store) query(_ context.Context, operation func(*sql.Conn) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureOpen(); err != nil {
		return err
	}
	return operation(s.conn)
}

func (s *Store) ensureOpen() error {
	if s.closed || s.conn == nil {
		return errors.New("state store is closed")
	}
	return nil
}

func (s *Store) secureSidecars() error {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		path := filepath.Join(s.stateDir, "state.db") + suffix
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), path)
		info, err := file.Stat()
		if err == nil && !info.Mode().IsRegular() {
			err = fmt.Errorf("refusing non-regular SQLite file %q", path)
		}
		if err == nil && info.Mode().Perm() != 0o600 {
			err = file.Chmod(0o600)
		}
		closeErr := file.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
