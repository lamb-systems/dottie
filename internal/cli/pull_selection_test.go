package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	urfave "github.com/urfave/cli/v3"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
)

func (fixture *pullTestFixture) recordAlias(t *testing.T, alias, accountDID string) {
	t.Helper()
	store, err := state.Open(fixture.paths)
	require.NoError(t, err)
	require.NoError(t, store.PutVaultSelection(context.Background(), state.VaultSelection{
		Vault: fixture.binding.Vault, DeviceID: "pull-test", RecordedAt: 1,
		Alias: alias, AccountDID: accountDID,
	}))
	require.NoError(t, store.Close())
}

func pullTestProvisionalDirectory(t *testing.T, fixture *pullTestFixture) string {
	t.Helper()
	directory, err := publicationstate.ProvisionalDirectory(
		fixture.paths.PublicationPendingDir(),
		fixture.binding,
	)
	require.NoError(t, err)
	return directory
}

func pullTestForeignVaultHex() string {
	vault := [32]byte{0x63}
	return hex.EncodeToString(vault[:])
}

func TestPullRefusesAScopeGrantBeforeDiscovery(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	before := pullTestDirectoryState(t, fixture.paths.PublicationStateDir())
	reader := &pullTestReader{view: fixture.view()}
	factoryCalls := 0
	session := &atproto.Session{DID: pullTestDID, Scopes: []string{"atproto"}}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, session, nil, reader, &factoryCalls)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Zero(t, factoryCalls, "the scope refusal reached account discovery")
	assert.Zero(t, reader.count())
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), "v2 publication profile")
	assert.Contains(t, stderr.String(), "unchanged")
	assert.Equal(t, before, pullTestDirectoryState(t, fixture.paths.PublicationStateDir()))
}

func TestPullRefusesAnUnavailableSessionBeforeTheScopeCheck(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{}
	factoryCalls := 0
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		nil,
		errors.New("synthetic keyring failure"),
		reader,
		&factoryCalls,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Zero(t, factoryCalls)
	assert.Zero(t, reader.count())
	assert.Equal(t, "dottie: pull refused: account session is unavailable\n", stderr.String())
}

func TestPullRefusesAnAccountThatDiffersFromTheDIDBinding(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{}
	factoryCalls := 0
	session := &atproto.Session{DID: "did:plc:zyxwvutsrqponmlkjihgfedc", Scopes: atproto.VaultScopes()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, session, nil, reader, &factoryCalls)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Zero(t, factoryCalls)
	assert.Zero(t, reader.count())
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), "differs from the --did publication binding")
}

func TestPullAdoptsThePublishedVaultWhenNoBindingIsStored(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	vaultCalls := 0
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		vaultCalls++
		return service.PublishedVault{Vault: fixture.binding.Vault}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(t, 1, vaultCalls, "the pull did not resolve the published vault exactly once")
	assert.Contains(t, stdout.String(), "vault: "+pullTestVaultHex()+" (adopted from the published position at self)\n")
	assert.Contains(t, stdout.String(), "pull: first-use\n")
	assert.Contains(t, stdout.String(), "pull: plan only; nothing was applied; repeat with --confirm ")
	assert.NoDirExists(t, fixture.paths.PublicationStateDir())
	pending := pullTestProvisionalDirectory(t, fixture)
	info, err := os.Stat(pending)
	require.NoError(t, err, "the unconfirmed newcomer pull did not provision the provisional store")
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	stored, err := publicationstate.ReadBinding(pending)
	require.NoError(t, err)
	assert.Equal(t, fixture.binding, stored, "the provisional binding was not recorded")
	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings)
}

func TestPullReportsAnUnavailableRegistryWithoutChangingTheVault(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{
			Vault:    fixture.binding.Vault,
			Registry: service.PublishedRegistry{Status: service.RegistryUnavailable},
		}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stderr.String(), "pull: the published vault registry is unavailable")
	assert.Contains(t, stderr.String(), "sign in again")
	assert.Contains(t, stdout.String(), "vault: "+pullTestVaultHex()+" (adopted from the published position at self)\n")
}

func TestPullResolvesALocalAliasWithoutContactingTheProvider(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	fixture.recordAlias(t, "work", pullTestDID)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	vaultCalls := 0
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		vaultCalls++
		return service.PublishedVault{}, errors.New("the provider must not be contacted for a local alias")
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", "work")
	require.Equal(t, 0, code, stderr.String())
	assert.Zero(t, vaultCalls, "a local alias contacted the provider")
	assert.Contains(
		t,
		stdout.String(),
		"vault: "+pullTestVaultHex()+" (resolved from the local alias work)",
	)
}

func TestPullResolvesAPublishedAliasAndStillRefusesItForNonInteractive(t *testing.T) {
	run := func(t *testing.T, args ...string) (int, string, string) {
		t.Helper()
		fixture := newPullTestFixture(t)
		fixture.configure(t, "")
		reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
		vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
			return service.PublishedVault{
				Vault: fixture.binding.Vault,
				Registry: service.PublishedRegistry{
					Status: service.RegistryVerified,
					Vaults: []publication.RegistryEntry{{
						Vault: fixture.binding.Vault,
						Head:  publication.HeadNSID + "/self",
						Alias: "work",
					}},
				},
			}, nil
		}
		var stdout, stderr bytes.Buffer
		code := 0
		command := newPullTestCommandWithVaults(
			t,
			fixture,
			&stdout,
			&stderr,
			&code,
			pullTestSession(),
			nil,
			reader,
			nil,
			pushTestDIDs(pullTestDID),
			vaults,
		)
		code = runPullForTest(command, &code, args...)
		return code, stdout.String(), stderr.String()
	}

	t.Run("reviewed run resolves it", func(t *testing.T) {
		code, stdout, stderr := run(t, "--did", pullTestDID, "--vault", "work")
		require.Equal(t, 0, code, stderr)
		assert.Contains(
			t,
			stdout,
			"vault: "+pullTestVaultHex()+" (resolved from the published alias work)",
		)
	})

	t.Run("unattended run refuses before provisioning", func(t *testing.T) {
		fixture := newPullTestFixture(t)
		fixture.configure(t, "")
		reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
		vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
			return service.PublishedVault{
				Vault: fixture.binding.Vault,
				Registry: service.PublishedRegistry{
					Status: service.RegistryVerified,
					Vaults: []publication.RegistryEntry{{
						Vault: fixture.binding.Vault,
						Head:  publication.HeadNSID + "/self",
						Alias: "work",
					}},
				},
			}, nil
		}
		var stdout, stderr bytes.Buffer
		code := 0
		command := newPullTestCommandWithVaults(
			t,
			fixture,
			&stdout,
			&stderr,
			&code,
			pullTestSession(),
			nil,
			reader,
			nil,
			pushTestDIDs(pullTestDID),
			vaults,
		)
		code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", "work", "--non-interactive")
		require.Equal(t, 3, code)
		assert.Contains(t, stderr.String(), "will not act on a vault chosen by a published alias")
		assert.Contains(t, stderr.String(), "nothing was changed")
		assert.NotContains(t, stdout.String(), "pull: first-use")
		assert.NoDirExists(t, fixture.paths.PublicationStateDir())
		assert.NoFileExists(t, filepath.Join(fixture.paths.AppStateDir(), "state.db"))
	})
}

func TestPullRefusesAnAliasThatResolvesNowhere(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{
			Vault:    fixture.binding.Vault,
			Registry: service.PublishedRegistry{Status: service.RegistryUnavailable},
		}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", "work")
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "no local vault records the alias work")
	assert.Contains(t, stderr.String(), publication.RegistryNSID)
}

func TestPullRendersTheSameVaultLineWithAVerifiedOrAbsentRegistry(t *testing.T) {
	run := func(status service.RegistryStatus, entries []publication.RegistryEntry) (string, string) {
		t.Helper()
		fixture := newPullTestFixture(t)
		fixture.configure(t, "")
		reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
		vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
			return service.PublishedVault{
				Vault:    fixture.binding.Vault,
				Registry: service.PublishedRegistry{Status: status, Vaults: entries},
			}, nil
		}
		var stdout, stderr bytes.Buffer
		code := 0
		command := newPullTestCommandWithVaults(
			t,
			fixture,
			&stdout,
			&stderr,
			&code,
			pullTestSession(),
			nil,
			reader,
			nil,
			pushTestDIDs(pullTestDID),
			vaults,
		)
		code = runPullForTest(command, &code, "--did", pullTestDID)
		require.Equal(t, 0, code, stderr.String())
		lines := strings.Split(stderr.String()+stdout.String(), "\n")
		return lines[0], stderr.String()
	}
	absentLine, absentErr := run(service.RegistryAbsent, nil)
	verifiedLine, verifiedErr := run(service.RegistryVerified, []publication.RegistryEntry{{
		Vault: [32]byte{0x62},
		Head:  "at://" + pullTestDID + "/" + publication.HeadNSID + "/self",
	}})
	assert.Equal(
		t,
		"vault: "+pullTestVaultHex()+" (adopted from the published position at self)",
		absentLine,
	)
	assert.Equal(t, absentLine, verifiedLine)
	assert.Equal(t, absentErr, verifiedErr)
	assert.NotContains(t, verifiedErr, "registry is unavailable")
}

func TestPullUsesTheExplicitVaultWithoutReadingThePublishedVault(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{view: fixture.view()}
	vaultCalls := 0
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		vaultCalls++
		return service.PublishedVault{Vault: [32]byte{0x77}}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Zero(t, vaultCalls, "an explicit --vault still read the published vault")
	assert.Equal(t, "pull: matches\n", stdout.String())
	assert.NotContains(t, stdout.String(), pullTestVaultHex())
}

func TestPullPrefersTheStoredBindingOverThePublishedVault(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{view: fixture.view()}
	vaultCalls := 0
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		vaultCalls++
		return service.PublishedVault{Vault: [32]byte{0x77}}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 0, code, stderr.String())
	assert.Zero(t, vaultCalls, "a recorded binding still read the published vault")
	assert.Equal(
		t,
		"vault: "+pullTestVaultHex()+" (resolved from the recorded binding)\npull: matches\n",
		stdout.String(),
	)
}

func TestPullRefusesAnAccountWithNoPublishedVault(t *testing.T) {
	fixture := newPullTestFixture(t)
	factoryCalls := 0
	reader := &pullTestReader{view: fixture.view()}
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{}, service.ErrPublicationHeadAbsent
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		&factoryCalls,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: no-publication\n", stdout.String())
	assert.Contains(t, stderr.String(), "the account publishes no v2 position record at self")
	assert.Contains(t, stderr.String(), "pass --vault")
	assert.Zero(t, reader.count(), "the refusal read the provider view")
	assert.Zero(t, factoryCalls, "the refusal constructed the provider reader")
	_, statErr := os.Lstat(fixture.paths.PublicationStateDir())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the refusal created the position store directory")
}

func TestPullTreatsAnUnresolvedPublishedVaultReadAsIndeterminate(t *testing.T) {
	fixture := newPullTestFixture(t)
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{}, atproto.ErrRevisionMoving
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		&pullTestReader{},
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 4, code)
	assert.Equal(t, "pull: unreadable (head)\n", stdout.String())
	assert.Contains(t, stderr.String(), "the published vault read did not resolve")
	_, statErr := os.Lstat(fixture.paths.PublicationStateDir())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the indeterminate read created the position store directory")
}

func TestPullWithoutAVaultStillRefusesAnUnusablePositionStore(t *testing.T) {
	fixture := newPullTestFixture(t)
	directory := fixture.paths.PublicationStateDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o755))
	vaultCalls := 0
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		vaultCalls++
		return service.PublishedVault{Vault: fixture.binding.Vault}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		&pullTestReader{},
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: unreadable (io)\n", stdout.String())
	assert.Contains(t, stderr.String(), "the local position store cannot be inspected read-only")
	assert.Zero(t, vaultCalls, "an unusable local store still read the published vault")
	info, err := os.Stat(directory)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "the refused store directory was repaired")
}

func TestPullRefusesAnUnsafePositionStoreWithoutRecreatingIt(t *testing.T) {
	fixture := newPullTestFixture(t)
	directory := fixture.paths.PublicationStateDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o755))
	reader := &pullTestReader{}
	factoryCalls := 0
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, &factoryCalls)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: unreadable (unsafe)\n", stdout.String())
	assert.Contains(t, stderr.String(), "neither created nor repaired")
	assert.Zero(t, reader.count(), "an unusable local store still contacted the provider")
	assert.Zero(t, factoryCalls, "an unusable local store still reached discovery")
	info, err := os.Stat(directory)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "the refused store directory was repaired")
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	assert.Empty(t, entries, "the refused store directory was populated")
}

func TestPullProvisionsAnAbsentPositionStoreAndAdoptsOnlyOnConfirm(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "pull: first-use\n")
	assert.Contains(t, stdout.String(), "apply: changes=1 unchanged=0\n")
	assert.Contains(t, stdout.String(), fmt.Sprintf("apply: write init.lua size=%d\n", len(pullTestBaseContent)))
	assert.Contains(t, stdout.String(), "pull: plan only; nothing was applied; repeat with --confirm ")
	assert.NotContains(t, stdout.String(), "pull: applied")
	assert.NoDirExists(t, fixture.paths.PublicationStateDir())
	pending := pullTestProvisionalDirectory(t, fixture)
	info, err := os.Stat(pending)
	require.NoError(t, err, "the unconfirmed newcomer pull did not provision the provisional store")
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	inspection, err := publicationstate.Inspect(context.Background(), pending, fixture.binding)
	require.NoError(t, err)
	assert.False(t, inspection.Present, "the unconfirmed newcomer pull accepted a floor")
	_, statErr := os.Lstat(fixture.targetPath("init.lua"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "the unconfirmed newcomer pull wrote a target file")
	token := pullTestConfirmation(t, stdout.String())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "pull: first-use\n")
	assert.Contains(
		t,
		stdout.String(),
		fmt.Sprintf("pull: applied changes=1 unchanged=0 bytes=%d\n", len(pullTestBaseContent)),
	)
	assert.Contains(t, stdout.String(), "floor: revision=1 generation=1 sequence=0\n")
	assert.NotContains(t, stdout.String(), "pull: applied but not accepted")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err, "the confirmed newcomer pull did not apply the remote snapshot")
	assert.Equal(t, pullTestBaseContent, string(content))
	target, err := os.Stat(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), target.Mode().Perm())
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, uint64(1), accepted.Revision)
	assert.Equal(t, uint64(1), accepted.Generation)
	assert.Equal(t, uint64(0), accepted.Sequence)
	assert.Equal(t, publicationstate.ProvenanceFirst, accepted.Provenance)

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(t, "pull: matches\n", stdout.String())
	assert.Equal(t, accepted.Revision, fixture.acceptedFloor(t).Revision)
}

func TestPullReportsAnEmptyProviderPositionWithoutAdoptingAnything(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: publicationstate.SuppliedRepositoryView{}}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(t, "pull: absent\n", stdout.String())
	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings)
	assert.NoDirExists(t, fixture.paths.PublicationStateDir())
}

func TestPullReportsAHeldStoreAsUnreadableAndTouchesNothing(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	held := fixture.openStore(t)
	defer func() { assert.NoError(t, held.Close()) }()
	before := pullTestDirectoryState(t, fixture.paths.PublicationStateDir())
	reader := &pullTestReader{}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: unreadable (locked)\n", stdout.String())
	assert.Zero(t, reader.count())
	assert.Equal(t, before, pullTestDirectoryState(t, fixture.paths.PublicationStateDir()))
}

func TestPullUsesItsOwnDirectoryWhenTheRootStoreIsBoundToAnotherVault(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	rootBinding, err := publicationstate.ReadBinding(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	reader := &pullTestReader{}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestForeignVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.NotContains(t, stdout.String(), "unreadable", "a foreign root store refused the vault it does not own")
	afterBinding, err := publicationstate.ReadBinding(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Equal(t, rootBinding, afterBinding, "the root store was changed")
	foreign := [32]byte{0x63}
	assert.NoDirExists(
		t,
		fixture.paths.PublicationStateDirFor(foreign),
		"the unaccepted foreign vault was installed",
	)
	assert.NotZero(t, reader.count(), "the foreign vault did not contact the provider")
}

func TestPullResolvesAnOmittedVaultFromTheStoredBinding(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{view: fixture.view()}
	vaultCalls := 0
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		vaultCalls++
		return service.PublishedVault{Vault: fixture.binding.Vault}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 0, code, stderr.String())
	assert.Zero(t, vaultCalls, "a recorded binding still read the published vault")
	assert.Equal(
		t,
		"vault: "+pullTestVaultHex()+" (resolved from the recorded binding)\npull: matches\n",
		stdout.String(),
	)
}

func TestPullRequiresTheAccountAndVaultSelectors(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{}
	factoryCalls := 0
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "invalid did", args: []string{"--did", "not-a-did", "--vault", pullTestVaultHex()}, want: "--did must be a valid account DID"},
		{name: "malformed vault", args: []string{"--did", pullTestDID, "--vault", "Not-An-Alias"}, want: "--vault must be a 32-byte hexadecimal identifier or a lowercase alias"},
		{name: "malformed confirmation", args: []string{"--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", "abcd"}, want: "--confirm must be the 32-byte hexadecimal confirmation printed by dottie pull"},
		{name: "positional argument", args: []string{"--did", pullTestDID, "--vault", pullTestVaultHex(), "extra"}, want: "pull takes no positional arguments"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := 0
			command := newPullTestCommand(
				t,
				fixture,
				&stdout,
				&stderr,
				&code,
				pullTestSession(),
				nil,
				reader,
				&factoryCalls,
			)
			code = runPullForTest(command, &code, test.args...)
			require.Equal(t, 2, code)
			assert.Contains(t, stderr.String(), test.want)
			assert.Empty(t, stdout.String())
		})
	}
	assert.Zero(t, factoryCalls)
}

func TestPullResolvesTheOnlyAuthorisedSessionWhenDIDIsOmitted(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{view: fixture.view()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithDIDs(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
	)
	code = runPullForTest(command, &code)
	require.Equal(t, 0, code, stderr.String())
	assert.Empty(t, stderr.String())
	assert.Equal(
		t,
		"account: "+pullTestDID+" (resolved from the only authorised session; --did was omitted)\nvault: "+pullTestVaultHex()+" (resolved from the recorded binding)\npull: matches\n",
		stdout.String(),
	)
}

func TestPullRefusesWithoutAnyAuthorisedSession(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{}
	factoryCalls := 0
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithDIDs(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		&factoryCalls,
		pushTestDIDs(),
	)
	code = runPullForTest(command, &code)
	require.Equal(t, 3, code)
	assert.Empty(t, stdout.String())
	assert.Equal(
		t,
		"dottie: pull refused: no account is authorised locally; run dottie account login --handle HANDLE, or pass --did DID or --handle HANDLE\n",
		stderr.String(),
	)
	assert.Zero(t, factoryCalls, "the refusal constructed the provider reader")
}

func TestPullRefusesTwoAuthorisedSessionsWithoutDID(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{view: fixture.view()}
	factoryCalls := 0
	var stdout, stderr bytes.Buffer
	code := 0
	other := "did:plc:zyxwvutsrqponmlkjihgfedc"
	command := newPullTestCommandWithDIDs(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		&factoryCalls,
		pushTestDIDs(pullTestDID, other),
	)
	code = runPullForTest(command, &code)
	require.Equal(t, 3, code)
	assert.Empty(t, stdout.String())
	assert.Equal(
		t,
		"dottie: pull refused: 2 accounts are authorised locally; --did or --handle is required to choose the account this command acts on\n",
		stderr.String(),
	)
	assert.Zero(t, factoryCalls, "the ambiguous refusal constructed the provider reader")
	_, statErr := os.Lstat(fixture.paths.PublicationStateDir())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the ambiguous refusal created the position store")
	assert.NoFileExists(t, fixture.targetPath("init.lua"), "the ambiguous refusal applied a file")
}

func TestPullProceedsWithTheExplicitDIDWhenTwoSessionsAreAuthorised(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{view: fixture.view()}
	var stdout, stderr bytes.Buffer
	code := 0
	other := "did:plc:zyxwvutsrqponmlkjihgfedc"
	command := newPullTestCommandWithDIDs(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(other, pullTestDID),
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(
		t,
		"vault: "+pullTestVaultHex()+" (resolved from the recorded binding)\npull: matches\n",
		stdout.String(),
	)
}

func TestPullRefusesAnExplicitDIDWithNoStoredSession(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{}
	factoryCalls := 0
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		nil,
		atproto.ErrSessionNotFound,
		reader,
		&factoryCalls,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Empty(t, stdout.String())
	assert.Equal(t, "dottie: pull refused: account session is unavailable\n", stderr.String())
	assert.Zero(t, factoryCalls, "a missing session constructed the provider reader")
}

func TestPullDoesNotProvisionAProviderSelectedVaultAfterAViewFailure(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{err: pullTestViewFailureError{reason: "chain"}}
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{Vault: fixture.binding.Vault}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	require.Equal(t, 3, code)
	_, err := os.Lstat(fixture.paths.PublicationStateDir())
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestPullDoesNotBindAProviderSelectedVaultWhenItsPayloadIsMissing(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: fixture.view()}
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{Vault: fixture.binding.Vault}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID)
	assert.NotZero(t, code)
	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings)
}

func TestPullRefusesAStaleConfirmationWithoutBindingANewcomer(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{Vault: fixture.binding.Vault}, nil
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithVaults(
		t,
		fixture,
		&stdout,
		&stderr,
		&code,
		pullTestSession(),
		nil,
		reader,
		nil,
		pushTestDIDs(pullTestDID),
		vaults,
	)
	code = runPullForTest(
		command,
		&code,
		"--did", pullTestDID,
		"--confirm", strings.Repeat("00", 32),
	)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "confirmation cannot be verified")
	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings)
}

func TestPullPublishedAliasReviewThenConfirmationUsesTheLocalBinding(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	vaults := func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
		return service.PublishedVault{
			Vault: fixture.binding.Vault,
			Registry: service.PublishedRegistry{
				Status: service.RegistryVerified,
				Vaults: []publication.RegistryEntry{{
					Vault: fixture.binding.Vault,
					Head:  publication.HeadNSID + "/self",
					Alias: "work",
				}},
			},
		}, nil
	}
	run := func(args ...string) (int, string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := 0
		command := newPullTestCommandWithVaults(
			t,
			fixture,
			&stdout,
			&stderr,
			&code,
			pullTestSession(),
			nil,
			reader,
			nil,
			pushTestDIDs(pullTestDID),
			vaults,
		)
		code = runPullForTest(command, &code, args...)
		return code, stdout.String(), stderr.String()
	}
	code, stdout, stderr := run("--did", pullTestDID, "--vault", "work")
	require.Equal(t, 0, code, stderr)
	token := pullTestConfirmation(t, stdout)
	code, stdout, stderr = run("--did", pullTestDID, "--vault", "work", "--confirm", token)
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, stderr, "confirmation cannot be verified")
	assert.Contains(t, stdout, "pull: applied")
}

func TestPullInstallDirectoryUsesARootWhenAbsentAndAChildWhenPresent(t *testing.T) {
	paths := newVaultResolutionTestPaths(t)
	vault := [32]byte{0x8c}
	directory, err := pullInstallDirectory(paths, vault, paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Equal(t, paths.PublicationStateDir(), directory)

	require.NoError(t, os.MkdirAll(paths.PublicationStateDir(), 0o700))
	require.NoError(t, os.Chmod(paths.PublicationStateDir(), 0o700))
	directory, err = pullInstallDirectory(paths, vault, paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Equal(t, paths.PublicationStateDirFor(vault), directory)
}
