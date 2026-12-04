package publicationstate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ErrProvisionalInstalledUndurable reports a store installed without confirmed durability.
var ErrProvisionalInstalledUndurable = errors.New(
	"the provisional store was installed but durability was not confirmed",
)

func ProvisionalDirectory(root string, binding Binding) (string, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", classified(ErrInvalid, StageOpen, ReasonBinding)
	}
	if err := validateBinding(binding); err != nil {
		return "", err
	}
	digest := sha256.New()
	writeProvisionalField(digest, []byte(binding.AccountDID))
	writeProvisionalField(digest, []byte(binding.Backend))
	writeProvisionalField(digest, []byte(binding.Repository))
	writeProvisionalField(digest, binding.Vault[:])
	writeProvisionalField(digest, []byte(binding.KeyLayout))
	return filepath.Join(root, "pending-"+hex.EncodeToString(digest.Sum(nil))), nil
}

func writeProvisionalField(digest interface{ Write([]byte) (int, error) }, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = digest.Write(length[:])
	_, _ = digest.Write(value)
}

func InstallProvisional(source, destination string, binding Binding) error {
	if !filepath.IsAbs(source) || filepath.Clean(source) != source ||
		!filepath.IsAbs(destination) || filepath.Clean(destination) != destination ||
		source == destination {
		return errors.New("provisional install paths are invalid")
	}
	stored, err := ReadBinding(source)
	if err != nil || stored != binding {
		return errors.New("provisional store binding does not match")
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		return errors.New("provisional install destination already exists")
	}
	if err := unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	for _, directory := range []string{filepath.Dir(source), filepath.Dir(destination)} {
		file, err := os.Open(directory)
		if err != nil {
			return err
		}
		syncErr := file.Sync()
		closeErr := file.Close()
		if syncErr != nil {
			return fmt.Errorf("%w: %v", ErrProvisionalInstalledUndurable, syncErr)
		}
		if closeErr != nil {
			return fmt.Errorf("%w: %v", ErrProvisionalInstalledUndurable, closeErr)
		}
	}
	return nil
}
