package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publicationstate"
)

func createForeignVaultStore(t *testing.T, fixture *pullTestFixture) string {
	t.Helper()
	binding := fixture.binding
	binding.Vault = [32]byte{0x63}
	directory := fixture.paths.PublicationStateDirFor(binding.Vault)
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := publicationstate.Open(directory, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	return directory
}

func TestPublicationStateLayoutSelectsTheOnlyVault(t *testing.T) {
	fixture := newPullTestFixture(t)
	layout, err := readPublicationStateLayout(fixture.paths)
	require.NoError(t, err)
	_, err = layout.single()
	require.ErrorIs(t, err, errNoLocalVault, "an empty layout selected a vault")

	store := fixture.openStore(t)
	require.NoError(t, store.Close())
	layout, err = readPublicationStateLayout(fixture.paths)
	require.NoError(t, err)
	only, err := layout.single()
	require.NoError(t, err)
	assert.Equal(t, fixture.paths.PublicationStateDir(), only.Directory, "the legacy directory")
	assert.Equal(t, fixture.binding.Vault, only.Binding.Vault, "the legacy vault")

	createForeignVaultStore(t, fixture)
	layout, err = readPublicationStateLayout(fixture.paths)
	require.NoError(t, err)
	_, err = layout.single()
	require.ErrorIs(t, err, errAmbiguousLocalVault, "a layout of two vaults selected one")
}

func TestPullRefusesSeveralLocalVaultsWithoutAVault(t *testing.T) {
	fixture := newPullTestFixture(t)
	store := fixture.openStore(t)
	require.NoError(t, store.Close())
	directory := createForeignVaultStore(t, fixture)
	reader := &pullTestReader{}
	factoryCalls := 0
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, &factoryCalls)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 3, code, stderr.String())

	assert.Contains(t, stderr.String(), "the local publication state holds several vaults", "the ambiguity refusal")
	assert.NotContains(t, stderr.String(), directory, "the refusal printed a state directory")
	assert.Zero(t, reader.count(), "an ambiguous vault selection contacted the provider")
	assert.Zero(t, factoryCalls, "an ambiguous vault selection reached discovery")
}

func TestPullVaultDirectoryPrefersTheEnumeration(t *testing.T) {
	fixture := newPullTestFixture(t)
	directory := createForeignVaultStore(t, fixture)
	resolved, err := publicationStateDirectory(fixture.paths, [32]byte{0x63}, fixture.binding.AccountDID)
	require.NoError(t, err)
	assert.Equal(t, directory, resolved, "an enumerated vault did not resolve to its own directory")

	root, err := publicationStateDirectory(fixture.paths, [32]byte{0x64}, fixture.binding.AccountDID)
	require.NoError(t, err)
	assert.Equal(
		t,
		fixture.paths.PublicationStateDir(),
		root,
		"an unknown vault with no root binding did not fall back to the root",
	)

	store := fixture.openStore(t)
	require.NoError(t, store.Close())
	occupied, err := publicationStateDirectory(fixture.paths, [32]byte{0x64}, fixture.binding.AccountDID)
	require.NoError(t, err)
	assert.Equal(
		t,
		fixture.paths.PublicationStateDirFor([32]byte{0x64}),
		occupied,
		"an unknown vault did not take its own directory when the root belongs to another vault",
	)
}

func TestPublicationStateDirectoryChoosesAndValidatesTheVaultDirectory(t *testing.T) {
	paths := newVaultResolutionTestPaths(t)
	binding := publicationstate.Binding{
		AccountDID: pushTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + pushTestDID,
		Vault:      [32]byte{0x71},
	}
	writeVaultResolutionBinding(t, paths, binding)

	rootDirectory, err := publicationStateDirectory(paths, binding.Vault, pushTestDID)
	require.NoError(t, err)
	assert.Equal(t, paths.PublicationStateDir(), rootDirectory, "the root binding did not resolve to the root")

	other := binding
	other.Vault = [32]byte{0x72}
	ownDirectory, err := publicationStateDirectory(paths, other.Vault, pushTestDID)
	require.NoError(t, err)
	assert.Equal(
		t,
		paths.PublicationStateDirFor(other.Vault),
		ownDirectory,
		"a second vault did not take its own directory",
	)

	require.NoError(t, os.MkdirAll(ownDirectory, 0o700))
	require.NoError(t, os.Chmod(ownDirectory, 0o700))
	otherStore, err := publicationstate.Open(ownDirectory, other)
	require.NoError(t, err)
	require.NoError(t, otherStore.Close())
	enumerated, err := publicationStateDirectory(paths, other.Vault, pushTestDID)
	require.NoError(t, err)
	assert.Equal(t, ownDirectory, enumerated, "an existing vault directory was not selected")
}

func TestPublicationStateDirectoryRefusesAContestedVault(t *testing.T) {
	paths := newVaultResolutionTestPaths(t)
	binding := publicationstate.Binding{
		AccountDID: pushTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + pushTestDID,
		Vault:      [32]byte{0x73},
	}
	writeVaultResolutionBinding(t, paths, binding)
	_, err := publicationStateDirectory(paths, binding.Vault, "did:plc:zyxwvutsrqponmlkjihgfedc")
	require.ErrorIs(t, err, errContestedVault)
}

func TestPublicationStateDirectoryRefusesResidueWithoutABinding(t *testing.T) {
	paths := newVaultResolutionTestPaths(t)
	root := paths.PublicationStateDir()
	require.NoError(t, os.MkdirAll(root, 0o700))
	require.NoError(t, os.Chmod(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "journal.db"), []byte("unresolved"), 0o600))
	_, err := publicationStateDirectory(paths, [32]byte{0x74}, pushTestDID)
	require.ErrorIs(t, err, errPublicationStateResidue)

	require.NoError(t, os.Remove(filepath.Join(root, "journal.db")))
	require.NoError(t, os.WriteFile(filepath.Join(root, "publication.db.lock"), nil, 0o600))
	directory, err := publicationStateDirectory(paths, [32]byte{0x74}, pushTestDID)
	require.NoError(t, err)
	assert.Equal(t, root, directory, "the store lock alone was treated as residue")
}

func TestPublicationStateDirectoryTreatsAnInitialDatabaseAsEmpty(t *testing.T) {
	paths := newVaultResolutionTestPaths(t)
	root := paths.PublicationStateDir()
	require.NoError(t, os.MkdirAll(root, 0o700))
	require.NoError(t, os.Chmod(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "publication.db"), nil, 0o600))
	directory, err := publicationStateDirectory(paths, [32]byte{0x75}, pushTestDID)
	require.NoError(t, err)
	assert.Equal(t, root, directory, "an initial database was not treated as empty")
}

func TestPublicationStateDirectoryRefusesAnUnsafeRoot(t *testing.T) {
	paths := newVaultResolutionTestPaths(t)
	root := paths.PublicationStateDir()
	require.NoError(t, os.MkdirAll(root, 0o700))
	require.NoError(t, os.Chmod(root, 0o755))
	_, err := publicationStateDirectory(paths, [32]byte{0x76}, pushTestDID)
	require.ErrorIs(t, err, errPublicationStoreUnsafe)
}

func TestOpenPublicationPositionStoreRefusesAMismatchedVaultName(t *testing.T) {
	paths := newVaultResolutionTestPaths(t)
	binding := publicationstate.Binding{
		AccountDID: pushTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + pushTestDID,
		Vault:      [32]byte{0x77},
	}
	_, err := openPublicationPositionStore(paths.PublicationStateDirFor([32]byte{0x78}), binding)
	require.ErrorIs(t, err, errPublicationStoreName)
}
