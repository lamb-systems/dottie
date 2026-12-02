package publicationstate

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func bindingDirectoryFixture(t *testing.T) (string, Binding) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "publication-state")
	binding := Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + binding.AccountDID
	return root, binding
}

func createBindingDirectory(t *testing.T, directory string, binding Binding) {
	t.Helper()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := Open(directory, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func vaultName(vault [32]byte) string {
	return hex.EncodeToString(vault[:])
}

func TestReadBindingDirectoriesReportsAnAbsentRoot(t *testing.T) {
	root, _ := bindingDirectoryFixture(t)
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	assert.Empty(t, directories, "an absent root reported a directory")
}

func TestReadBindingDirectoriesReportsTheLegacyRootLayout(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 1, "directory count")
	assert.Equal(t, root, directories[0].Directory, "legacy directory")
	assert.Equal(t, binding.Vault, directories[0].Binding.Vault, "legacy vault")
}

func TestReadBindingDirectoriesReportsOneDirectoryPerVault(t *testing.T) {
	root, first := bindingDirectoryFixture(t)
	second := first
	second.Vault = [32]byte{0x63}
	createBindingDirectory(t, root, first)
	createBindingDirectory(t, filepath.Join(root, vaultName(second.Vault)), second)
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 2, "directory count")
	assert.Equal(t, root, directories[0].Directory, "the legacy directory is reported first")
	assert.Equal(t, first.Vault, directories[0].Binding.Vault, "first vault")
	assert.Equal(t, filepath.Join(root, vaultName(second.Vault)), directories[1].Directory, "second directory")
	assert.Equal(t, second.Vault, directories[1].Binding.Vault, "second vault")
}

func TestReadBindingDirectoriesIgnoresOtherEntries(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "payloads"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "journal.db"), nil, 0o600))
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 1, "an unrelated entry was reported as a vault directory")
	assert.Equal(t, binding.Vault, directories[0].Binding.Vault, "vault")
}

func TestReadBindingDirectoriesReportsAnEmptyVaultDirectoryAsAbsent(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	empty := filepath.Join(root, vaultName([32]byte{0x64}))
	require.NoError(t, os.MkdirAll(empty, 0o700))
	require.NoError(t, os.Chmod(empty, 0o700))
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 1, "an unprovisioned vault directory was reported")
	assert.Equal(t, root, directories[0].Directory, "legacy directory")
}

func TestReadBindingDirectoriesRefusesAVaultNameThatIsNotADirectory(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	path := filepath.Join(root, vaultName([32]byte{0x65}))
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	directories, err := ReadBindingDirectories(root)
	require.Error(t, err, "a vault-named file was accepted as a vault directory")
	assert.Nil(t, directories, "a refused read returned directories")
}

func TestReadBindingDirectoriesRefusesAnUnsafeRoot(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	require.NoError(t, os.Chmod(root, 0o755))
	directories, err := ReadBindingDirectories(root)
	require.Error(t, err, "an unsafe store was reported as readable")
	assert.Nil(t, directories, "a refused read returned directories")
}

func TestReadBindingDirectoriesRefusesARelativeRoot(t *testing.T) {
	directories, err := ReadBindingDirectories("publication-state")
	require.Error(t, err, "a relative root was accepted")
	assert.Nil(t, directories, "a refused read returned directories")
}
