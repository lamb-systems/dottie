package publicationstate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
)

func TestInstallProvisionalMovesTheStoreOnce(t *testing.T) {
	root := t.TempDir()
	binding := Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx", Backend: BackendPublicRepo,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx", Vault: [32]byte{0x71},
	}
	source, err := ProvisionalDirectory(root, binding)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(source, 0o700))
	require.NoError(t, os.Chmod(source, 0o700))
	store, err := Open(source, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	destination := filepath.Join(root, "installed")

	require.NoError(t, InstallProvisional(source, destination, binding))
	stored, err := ReadBinding(destination)
	require.NoError(t, err)
	assert.Equal(t, binding, stored)
	_, err = os.Lstat(source)
	require.ErrorIs(t, err, os.ErrNotExist)

	again, err := ProvisionalDirectory(root, binding)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(again, 0o700))
	require.NoError(t, os.Chmod(again, 0o700))
	store, err = Open(again, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	require.Error(t, InstallProvisional(again, destination, binding))
}

func TestProvisionalDirectoryIsBindingSpecific(t *testing.T) {
	root := t.TempDir()
	first := Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx", Backend: BackendPublicRepo,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx", Vault: [32]byte{0x72},
	}
	second := first
	second.KeyLayout = publication.KeyLayoutExtra
	firstDirectory, err := ProvisionalDirectory(root, first)
	require.NoError(t, err)
	secondDirectory, err := ProvisionalDirectory(root, second)
	require.NoError(t, err)
	assert.NotEqual(t, firstDirectory, secondDirectory)
}
