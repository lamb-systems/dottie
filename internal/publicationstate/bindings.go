package publicationstate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sort"
)

const vaultDirectoryNameBytes = 64

type BindingDirectory struct {
	Directory string
	Binding   Binding
}

func ReadBindingDirectories(root string) ([]BindingDirectory, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, classified(ErrInvalid, StageInspect, ReasonBinding)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, classified(ErrStorage, StageInspect, ReasonIO)
	}
	directories := make([]BindingDirectory, 0, len(entries)+1)
	rootBinding, err := ReadBinding(root)
	switch {
	case err == nil:
		directories = append(directories, BindingDirectory{Directory: root, Binding: rootBinding})
	case bindingDirectoryAbsent(err):
	default:
		return nil, err
	}
	for _, entry := range entries {
		if !vaultDirectoryName(entry.Name()) {
			continue
		}
		directory := filepath.Join(root, entry.Name())
		if !entry.IsDir() {
			return nil, classified(ErrStorage, StageInspect, ReasonIO)
		}
		binding, err := ReadBinding(directory)
		if err != nil {
			if bindingDirectoryAbsent(err) {
				continue
			}
			return nil, err
		}
		directories = append(directories, BindingDirectory{Directory: directory, Binding: binding})
	}
	sort.Slice(directories, func(i, j int) bool {
		left, right := directories[i], directories[j]
		if compared := bytes.Compare(left.Binding.Vault[:], right.Binding.Vault[:]); compared != 0 {
			return compared < 0
		}
		return left.Directory < right.Directory
	})
	return directories, nil
}

func vaultDirectoryName(name string) bool {
	if len(name) != vaultDirectoryNameBytes {
		return false
	}
	for _, character := range name {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func bindingDirectoryAbsent(err error) bool {
	var storeError *Error
	return errors.As(err, &storeError) && storeError.Reason() == ReasonPositionAbsent
}
