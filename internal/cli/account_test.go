package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	urfave "github.com/urfave/cli/v3"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
)

func accountTestEnv(paths platform.Paths) func(string) string {
	return func(key string) string {
		switch key {
		case "HOME":
			return paths.Home
		case "XDG_CONFIG_HOME":
			return paths.ConfigHome
		case "XDG_STATE_HOME":
			return paths.StateHome
		case "XDG_CACHE_HOME":
			return paths.CacheHome
		case "XDG_DATA_HOME":
			return paths.DataHome
		}
		return ""
	}
}

type memoryAccountKeyring struct {
	storeCalls int
}

func (k *memoryAccountKeyring) Close() error {
	return nil
}

type flushRecordingWriter struct {
	buffer bytes.Buffer
	flush  int
}

func (writer *flushRecordingWriter) Write(data []byte) (int, error) {
	return writer.buffer.Write(data)
}

func (writer *flushRecordingWriter) Flush() error {
	writer.flush++
	return nil
}

type injectedBootstrapPreflight struct {
	transport atproto.Transport
	reader    atproto.RevisionReader
	did       string
}

func (port injectedBootstrapPreflight) Preflight(
	ctx context.Context,
	vault [32]byte,
) (publication.KeyLayout, error) {
	return atproto.PreflightPublicationLayout(ctx, port.reader, port.transport, port.did, vault)
}

func TestAccountBootstrapRecordsAPublishedAlias(t *testing.T) {
	root := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(root, "home"),
		ConfigHome: filepath.Join(root, "config"),
		StateHome:  filepath.Join(root, "state"),
		CacheHome:  filepath.Join(root, "cache"),
		DataHome:   filepath.Join(root, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	repositoryKey, err := atprototest.NewSigningKey()
	require.NoError(t, err)
	pds, err := atprototest.NewMemoryPDS(did, repositoryKey)
	require.NoError(t, err)
	method := pds.VerificationMethod()
	reader := atproto.RevisionReader{
		Transport:     pds,
		DIDDocumentID: did,
		VerificationMethods: []atproto.VerificationMethod{{
			ID:                 method.ID,
			Type:               method.Type,
			Controller:         method.Controller,
			PublicKeyMultibase: method.PublicKeyMultibase,
		}},
	}
	factory := func(_ context.Context, command *urfave.Command) (bootstrapCoordinator, func(), error) {
		if command.String("did") != did {
			return nil, func() {}, errors.New("unexpected authenticated identity")
		}
		store, err := state.Open(paths)
		if err != nil {
			return nil, func() {}, err
		}
		port := injectedBootstrapPreflight{transport: pds, reader: reader, did: did}
		coordinator, err := service.NewCoordinator(service.Dependencies{
			State: store, GenesisPreflight: port,
			Clock: func() time.Time { return time.Unix(1_800_000_000, 0) },
		})
		if err != nil {
			_ = store.Close()
			return nil, func() {}, err
		}
		return coordinator, func() { _ = store.Close() }, nil
	}
	open := func() (accountKeyring, error) { return &memoryAccountKeyring{}, nil }
	run := func(args ...string) (int, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := 0
		command := newAccountCommandWithFactories(
			&stdout,
			&stderr,
			open,
			&code,
			accountSessionOptions{env: accountTestEnv(paths)},
			factory,
		)
		code = runAccountCommandForAccountTest(command, &code, args...)
		return code, stdout.String() + stderr.String()
	}
	t.Setenv("HOME", paths.Home)
	t.Setenv("XDG_CONFIG_HOME", paths.ConfigHome)
	t.Setenv("XDG_STATE_HOME", paths.StateHome)
	t.Setenv("XDG_CACHE_HOME", paths.CacheHome)
	t.Setenv("XDG_DATA_HOME", paths.DataHome)

	code, output := run(
		"bootstrap", "--vault-name", "personal", "--device-id", "root-device", "--did", did, "--alias", "work",
	)
	require.Equal(t, 0, code, output)
	assert.Contains(t, output, "vault alias: work (published in the vault registry)")

	store, err := state.Open(paths)
	require.NoError(t, err)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, "work", selections[0].Alias)
	assert.Equal(t, did, selections[0].AccountDID)
	require.NoError(t, store.Close())
}

func TestAccountBootstrapRecordsAnAliasWhenTheDIDComesFromAHandle(t *testing.T) {
	store, err := state.Open(platform.Paths{StateHome: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	coordinator, err := service.NewCoordinator(service.Dependencies{
		State: store,
		Clock: func() time.Time { return time.Unix(1_800_000_000, 0) },
	})
	require.NoError(t, err)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	command := &urfave.Command{
		Name: "bootstrap",
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "vault-name"},
			&urfave.StringFlag{Name: "did"},
			&urfave.StringFlag{Name: "handle"},
			&urfave.StringFlag{Name: "alias"},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			if err := command.Set("did", did); err != nil {
				return err
			}
			alias, fromName, err := bootstrapAlias(command)
			require.NoError(t, err)
			result, err := coordinator.InitializeVault(ctx, service.BootstrapRequest{
				VaultName:     command.String("vault-name"),
				DeviceID:      "root-device",
				Alias:         alias,
				AliasFromName: fromName,
				AccountDID:    command.String("did"),
			})
			require.NoError(t, err)
			assert.Equal(t, "main", result.Alias)
			assert.False(t, result.AliasDropped)
			return nil
		},
	}
	require.NoError(t, command.Run(
		context.Background(),
		[]string{"bootstrap", "--vault-name", "main", "--handle", "you.example.com"},
	))
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, "main", selections[0].Alias)
	assert.Equal(t, did, selections[0].AccountDID)
}

func TestAccountBootstrapDropsAConflictingDefaultAlias(t *testing.T) {
	store, err := state.Open(platform.Paths{StateHome: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	coordinator, err := service.NewCoordinator(service.Dependencies{
		State: store,
		Clock: func() time.Time { return time.Unix(1_800_000_000, 0) },
	})
	require.NoError(t, err)
	ctx := context.Background()
	first, err := coordinator.InitializeVault(ctx, service.BootstrapRequest{
		VaultName: "personal", DeviceID: "root-device", Alias: "personal", AliasFromName: true,
		AccountDID: "did:plc:one",
	})
	require.NoError(t, err)
	assert.Equal(t, "personal", first.Alias)
	assert.False(t, first.AliasDropped)

	second, err := coordinator.InitializeVault(ctx, service.BootstrapRequest{
		VaultName: "personal", DeviceID: "root-device", Alias: "personal", AliasFromName: true,
		AccountDID: "did:plc:one",
	})
	require.NoError(t, err)
	assert.Empty(t, second.Alias)
	assert.True(t, second.AliasDropped)
	assert.NotEqual(t, first.Vault, second.Vault)
}

func TestAccountBootstrapCommandRecordsLocalIdentityWithoutPublishing(t *testing.T) {
	root := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(root, "home"),
		ConfigHome: filepath.Join(root, "config"),
		StateHome: filepath.Join(
			root,
			"state",
		),
		CacheHome: filepath.Join(root, "cache"),
		DataHome:  filepath.Join(root, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	repositoryKey, err := atprototest.NewSigningKey()
	require.NoError(t, err)
	pds, err := atprototest.NewMemoryPDS(did, repositoryKey)
	require.NoError(t, err)
	method := pds.VerificationMethod()
	reader := atproto.RevisionReader{
		Transport:     pds,
		DIDDocumentID: did,
		VerificationMethods: []atproto.VerificationMethod{
			{
				ID:                 method.ID,
				Type:               method.Type,
				Controller:         method.Controller,
				PublicKeyMultibase: method.PublicKeyMultibase,
			},
		},
	}
	keyring := &memoryAccountKeyring{}
	factory := func(_ context.Context, command *urfave.Command) (bootstrapCoordinator, func(), error) {
		if command.String("did") != did {
			return nil, func() {}, errors.New("unexpected authenticated identity")
		}
		store, err := state.Open(paths)
		if err != nil {
			return nil, func() {}, err
		}
		port := injectedBootstrapPreflight{transport: pds, reader: reader, did: did}
		coordinator, err := service.NewCoordinator(service.Dependencies{
			State: store, GenesisPreflight: port,
			Clock: func() time.Time { return time.Unix(1_800_000_000, 0) },
		})
		if err != nil {
			_ = store.Close()
			return nil, func() {}, err
		}
		return coordinator, func() { _ = store.Close() }, nil
	}
	open := func() (accountKeyring, error) { return keyring, nil }
	runArgs := func(args []string, stdout, stderr io.Writer) int {
		code := 0
		command := newAccountCommandWithFactories(stdout, stderr, open, &code,
			accountSessionOptions{env: accountTestEnv(paths)}, factory)
		return runAccountCommandForAccountTest(command, &code, args...)
	}
	run := func(stdout, stderr io.Writer) int {
		return runArgs(
			[]string{"bootstrap", "--vault-name", "personal", "--device-id", "root-device", "--did", did},
			stdout,
			stderr,
		)
	}
	var stderr bytes.Buffer
	emptyRevision, err := reader.Read(context.Background(), did)
	require.NoError(t, err)
	assert.Empty(t, emptyRevision.Membership())
	stdout := &flushRecordingWriter{}
	code := run(stdout, &stderr)
	require.Equal(t, 0, code)
	assert.Empty(t, stderr.String())
	assert.Contains(t, stdout.buffer.String(), "bootstrap: local-identity-recorded")
	assert.NotContains(t, stdout.buffer.String(), "record target:")
	assert.NotContains(t, stdout.buffer.String(), "commit:")
	assert.NotContains(t, strings.ToLower(stdout.buffer.String()), "kit")
	assert.Zero(t, stdout.flush)
	store, err := state.Open(paths)
	require.NoError(t, err)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, "root-device", selections[0].DeviceID)
	assert.Contains(t, stdout.buffer.String(), hex.EncodeToString(selections[0].Vault[:]))
	require.NoError(t, store.Close())
	revision, err := reader.Read(context.Background(), did)
	require.NoError(t, err)
	assert.Empty(t, revision.Membership())
	assert.Equal(t, emptyRevision.CommitCID(), revision.CommitCID())
	stdout.buffer.Reset()
	stderr.Reset()
	code = run(stdout, &stderr)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "already has an unpublished original vault")
	store, err = state.Open(paths)
	require.NoError(t, err)
	selections, err = store.VaultSelections(context.Background())
	require.NoError(t, err)
	assert.Len(t, selections, 1)
	require.NoError(t, store.Close())
}

func TestAccountKeyringFactoryErrorDoesNotExposeDetails(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	open := func() (accountKeyring, error) { return nil, errors.New("synthetic backend detail") }
	var stdout, stderr bytes.Buffer
	code := runAccount(
		[]string{
			"bootstrap",
			"--vault-name",
			"vault",
			"--device-id",
			"root",
			"--did",
			"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
		},
		&stdout,
		&stderr,
		open,
	)
	require.Equal(t, 1, code, "keyring error exit code")
	assert.NotContains(t, stderr.String(), "synthetic backend detail", "keyring detail leaked")
}

func TestAccountBootstrapRefusesAccountHoldingADottiePublication(t *testing.T) {
	root := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(root, "home"),
		ConfigHome: filepath.Join(root, "config"),
		StateHome: filepath.Join(
			root,
			"state",
		),
		CacheHome: filepath.Join(root, "cache"),
		DataHome:  filepath.Join(root, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	repositoryKey, err := atprototest.NewSigningKey()
	require.NoError(t, err)
	pds, err := atprototest.NewMemoryPDS(did, repositoryKey)
	require.NoError(t, err)
	method := pds.VerificationMethod()
	reader := atproto.RevisionReader{
		Transport:     pds,
		DIDDocumentID: did,
		VerificationMethods: []atproto.VerificationMethod{
			{
				ID:                 method.ID,
				Type:               method.Type,
				Controller:         method.Controller,
				PublicKeyMultibase: method.PublicKeyMultibase,
			},
		},
	}
	seed := []byte(`{"repo":"` + did + `","swapCommit":"` + pds.CurrentRevision().CommitCID.String() + `","writes":[` +
		`{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.actor.profile","rkey":"self","value":{"$type":"app.bsky.actor.profile","probe":"bootstrap"}},` +
		`{"$type":"com.atproto.repo.applyWrites#create","collection":"` + atproto.VaultHeadNSID + `","rkey":"self","value":{"$type":"` + atproto.VaultHeadNSID + `","schemaVersion":2}}]}`)
	status, _, err := pds.Do(
		context.Background(),
		"POST",
		"com.atproto.repo.applyWrites",
		nil,
		seed,
		"application/json",
	)
	require.NoError(t, err)
	require.Equal(t, 200, status)
	before, err := reader.Read(context.Background(), did)
	require.NoError(t, err)
	require.Len(t, before.Membership(), 2)
	keyring := &memoryAccountKeyring{}
	factory := func(_ context.Context, command *urfave.Command) (bootstrapCoordinator, func(), error) {
		if command.String("did") != did {
			return nil, func() {}, errors.New("unexpected authenticated identity")
		}
		store, err := state.Open(paths)
		if err != nil {
			return nil, func() {}, err
		}
		coordinator, err := service.NewCoordinator(service.Dependencies{
			State:            store,
			GenesisPreflight: injectedBootstrapPreflight{transport: pds, reader: reader, did: did},
		})
		if err != nil {
			_ = store.Close()
			return nil, func() {}, err
		}
		return coordinator, func() { _ = store.Close() }, nil
	}
	open := func() (accountKeyring, error) { return keyring, nil }
	var stdout, stderr bytes.Buffer
	code := 0
	command := newAccountCommandWithFactories(&stdout, &stderr, open, &code,
		accountSessionOptions{env: accountTestEnv(paths)}, factory)
	code = runAccountCommandForAccountTest(
		command,
		&code,
		"bootstrap",
		"--vault-name",
		"personal",
		"--device-id",
		"root-device",
		"--did",
		did,
	)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "legacy Dottie publication")
	assert.Zero(t, keyring.storeCalls)
	store, err := state.Open(paths)
	require.NoError(t, err)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	assert.Empty(t, selections)
	require.NoError(t, store.Close())
	after, err := reader.Read(context.Background(), did)
	require.NoError(t, err)
	assert.Len(t, after.Membership(), 2)
	assert.Equal(t, before.CommitCID(), after.CommitCID())
}

func runAccountCommandForAccountTest(root *urfave.Command, exitCode *int, args ...string) int {
	ctx := context.Background()
	if err := root.Run(ctx, append([]string{"account"}, args...)); err != nil && *exitCode == 0 {
		root.ExitErrHandler(ctx, root, err)
	}
	return *exitCode
}

func accountTestHead(t *testing.T, vault [32]byte) []byte {
	t.Helper()
	digest, err := multihash.Sum([]byte("account bootstrap head"), multihash.SHA2_256, -1)
	require.NoError(t, err)
	encoded, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: vault,
		SnapshotCID: cid.NewCidV1(cid.DagCBOR, digest).Bytes(),
	})
	require.NoError(t, err)
	return encoded
}

func TestAccountBootstrapRecordsTheExtraLayoutBinding(t *testing.T) {
	root := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(root, "home"),
		ConfigHome: filepath.Join(root, "config"),
		StateHome:  filepath.Join(root, "state"),
		CacheHome:  filepath.Join(root, "cache"),
		DataHome:   filepath.Join(root, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	repositoryKey, err := atprototest.NewSigningKey()
	require.NoError(t, err)
	pds, err := atprototest.NewMemoryPDS(did, repositoryKey)
	require.NoError(t, err)
	method := pds.VerificationMethod()
	reader := atproto.RevisionReader{
		Transport: pds, DIDDocumentID: did,
		VerificationMethods: []atproto.VerificationMethod{{
			ID: method.ID, Type: method.Type, Controller: method.Controller,
			PublicKeyMultibase: method.PublicKeyMultibase,
		}},
	}
	value, err := publication.RecordToJSON(accountTestHead(t, [32]byte{0x51, 0x61}))
	require.NoError(t, err)
	body := []byte(
		`{"repo":"` + did + `","swapCommit":"` + pds.CurrentRevision().CommitCID.String() +
			`","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"` +
			publication.HeadNSID + `","rkey":"self","value":` + string(value) + `}]}`,
	)
	status, _, err := pds.Do(
		context.Background(),
		"POST",
		"com.atproto.repo.applyWrites",
		nil,
		body,
		"application/json",
	)
	require.NoError(t, err)
	require.Equal(t, 200, status)

	factory := func(context.Context, *urfave.Command) (bootstrapCoordinator, func(), error) {
		store, err := state.Open(paths)
		if err != nil {
			return nil, func() {}, err
		}
		coordinator, err := service.NewCoordinator(service.Dependencies{
			State: store, Paths: paths, GenesisPreflight: injectedBootstrapPreflight{
				transport: pds, reader: reader, did: did,
			},
		})
		if err != nil {
			_ = store.Close()
			return nil, func() {}, err
		}
		return coordinator, func() { _ = store.Close() }, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newAccountCommandWithFactories(
		&stdout, &stderr, func() (accountKeyring, error) { return &memoryAccountKeyring{}, nil },
		&code, accountSessionOptions{env: accountTestEnv(paths)}, factory,
	)
	code = runAccountCommandForAccountTest(
		command, &code, "bootstrap", "--vault-name", "extra", "--device-id", "root-device", "--did", did,
	)
	require.Equal(t, 0, code, stderr.String())
	store, err := state.Open(paths)
	require.NoError(t, err)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	require.NoError(t, store.Close())
	binding, err := publicationstate.ReadBinding(paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Equal(t, selections[0].Vault, binding.Vault)
	assert.Equal(t, publication.KeyLayoutExtra, binding.KeyLayout)
}

func TestSessionGenesisPreflightReadsTheCurrentRegistryGrant(t *testing.T) {
	session := &atproto.Session{Scopes: atproto.VaultScopes()}
	port := sessionGenesisPreflight{session: session}
	assert.False(t, port.registryGranted())
	session.Scopes = atproto.RequestedLoginScopes()
	assert.True(t, port.registryGranted())
	port.session = nil
	assert.False(t, port.registryGranted())
}
