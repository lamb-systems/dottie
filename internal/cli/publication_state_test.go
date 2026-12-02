package cli

import (
	"bytes"
	"os"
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
	assert.Equal(
		t,
		directory,
		publicationStateDirectoryFor(fixture.paths, [32]byte{0x63}),
		"an enumerated vault did not resolve to its own directory",
	)
	assert.Equal(
		t,
		fixture.paths.PublicationStateDir(),
		publicationStateDirectoryFor(fixture.paths, [32]byte{0x64}),
		"an unknown vault did not fall back to the root",
	)
}
