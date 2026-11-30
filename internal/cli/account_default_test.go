package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
)

func defaultAccountTestPaths(t *testing.T) platform.Paths {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	configHome := filepath.Join(root, "config")
	stateHome := filepath.Join(root, "state")
	for _, directory := range []string{home, configHome, stateHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	return paths
}

func runAccountDefaultForTest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runAccountDefaultWithOptionsForTest(t, accountSessionOptions{env: os.Getenv}, args...)
}

func runAccountDefaultWithOptionsForTest(
	t *testing.T,
	options accountSessionOptions,
	args ...string,
) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		args,
		func() (accountKeyring, error) { return newMemoryOAuthKeyring(), nil },
		options,
		&stdout,
		&stderr,
	)
	return code, stdout.String(), stderr.String()
}

func TestAccountDefaultSetsShowsAndClearsDIDAndPreservesTargets(t *testing.T) {
	paths := defaultAccountTestPaths(t)
	seeded := config.Default()
	seeded.Targets = []config.Target{{
		ID: "files", Source: model.SourceFiles,
		Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}}
	require.NoError(t, writeCLIConfig(paths, seeded))

	code, stdout, stderr := runAccountDefaultForTest(t, "default")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: none\n", stdout)

	code, stdout, stderr = runAccountDefaultForTest(t, "default", "--did", accountTestDID)
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: "+accountTestDID+"\n", stdout)

	loaded, err := config.Load(paths)
	require.NoError(t, err)
	assert.Equal(t, accountTestDID, loaded.DefaultDID)
	assert.Equal(t, seeded.Targets, loaded.Targets)
	assert.Equal(t, uint64(1), loaded.SelectionRevision)

	code, stdout, stderr = runAccountDefaultForTest(t, "default")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: "+accountTestDID+"\n", stdout)

	code, stdout, stderr = runAccountDefaultForTest(t, "default", "--clear")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: none\n", stdout)

	loaded, err = config.Load(paths)
	require.NoError(t, err)
	assert.Empty(t, loaded.DefaultDID)
	assert.Equal(t, seeded.Targets, loaded.Targets)
}

func TestAccountStatusUsesConfiguredDefaultAndHandleOverrides(t *testing.T) {
	paths := defaultAccountTestPaths(t)
	configured := config.Default()
	configured.DefaultDID = accountTestDID
	require.NoError(t, writeCLIConfig(paths, configured))
	fake := newCLIOAuthFake(t)
	keyring := newMemoryOAuthKeyring()
	seedCLISession(t, keyring, atproto.SessionStateUsable)
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"status"},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "authorization: usable")
	assert.Empty(t, stderr.String())
	assert.Empty(t, fake.requests, "a configured default DID required discovery")

	configured.DefaultDID = "did:plc:zyxwvutsrqponmlkjihgfedc"
	require.NoError(t, writeCLIConfig(paths, configured))
	stdout.Reset()
	stderr.Reset()
	code = runAccountWithSession(
		[]string{"status", "--handle", accountTestHandle},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "did: "+accountTestDID)
	assert.NotContains(t, stdout.String(), "did:plc:zyxwvutsrqponmlkjihgfedc")
	assert.Empty(t, stderr.String())
}

func TestAccountDefaultResolvesHandleToDID(t *testing.T) {
	paths := defaultAccountTestPaths(t)
	fake := newCLIOAuthFake(t)
	code, stdout, stderr := runAccountDefaultWithOptionsForTest(
		t,
		cliSessionOptions(fake),
		"default",
		"--handle",
		accountTestHandle,
	)
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: "+accountTestDID+"\n", stdout)
	assert.NotEmpty(t, fake.requests)
	loaded, err := config.Load(paths)
	require.NoError(t, err)
	assert.Equal(t, accountTestDID, loaded.DefaultDID)
}

func TestAccountDefaultRejectsInvalidArguments(t *testing.T) {
	defaultAccountTestPaths(t)
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "invalid DID", args: []string{"default", "--did", "not-a-did"}, want: "--did must be a valid account DID"},
		{name: "invalid handle", args: []string{"default", "--handle", "not a handle"}, want: "--handle must be a valid account handle"},
		{name: "both selectors", args: []string{"default", "--did", accountTestDID, "--handle", accountTestHandle}, want: "--did or --handle, not both"},
		{name: "clear and did", args: []string{"default", "--did", accountTestDID, "--clear"}, want: "not more than one"},
		{name: "clear and handle", args: []string{"default", "--handle", accountTestHandle, "--clear"}, want: "not more than one"},
		{name: "positional", args: []string{"default", "extra"}, want: "accepts no positional arguments"},
	} {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, stderr := runAccountDefaultForTest(t, test.args...)
			require.Equal(t, 2, code, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, test.want)
		})
	}
}
