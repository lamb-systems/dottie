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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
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

const positionTestDID = "did:plc:abcdefghijklmnopqrstuvwx"

func positionTestBinding() publicationstate.Binding {
	binding := publicationstate.Binding{
		AccountDID: positionTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + positionTestDID,
	}
	binding.Vault = [32]byte{0x09, 0x11, 0x23}
	return binding
}

func positionTestDirectory(t *testing.T) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	directory := paths.PublicationStateDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	return directory
}

func newPositionFloorStore(
	t *testing.T,
	directory string,
	binding publicationstate.Binding,
) (*publicationstate.Store, publicationstate.Floor) {
	t.Helper()
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{
			{
				ID:            "files",
				Source:        model.SourceFiles,
				SourceVersion: model.SourceVersion,
				Root:          &model.FileRoot{Base: model.RootHome, Path: "synthetic", Kind: model.SelectionDirectory},
			},
		},
		Entries: []model.Entry{
			{
				TargetID: "files",
				File: &model.FileEntry{
					Path:    "settings.ini",
					State:   model.FilePresent,
					Kind:    model.FileRegular,
					Content: []byte("synthetic position status"),
					Mode:    0o600,
				},
			},
		},
	}
	packed, err := packed.Pack(snapshot)
	require.NoError(t, err)
	blobCID, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion,
		Vault:         binding.Vault,
		PublicationID: [16]byte{0x25, 0x71},
		Parent:        []byte{},
		Segments: []publication.SnapshotSegment{{
			Target: snapshot.Targets[0], Form: publication.SegmentFormPacked,
			Blob: publication.BlobReference{
				CID:      blobCID,
				Size:     uint64(len(packed.Payload)),
				MIMEType: publication.SnapshotBlobMIMEType,
			},
		}},
	}
	recordRaw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(recordRaw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          binding.Vault,
			PublicationSeq: 0,
			SnapshotCID:    recordCID,
		},
	)
	require.NoError(t, err)
	observation := publicationstate.Observation{
		Origin: binding,
		SuppliedContext: publicationstate.SuppliedContext{
			RepositoryRevision: "synthetic-revision",
			RepositoryDigest:   []byte{1, 2, 3},
		},
		Head:      head,
		Snapshots: []publicationstate.SnapshotBlock{{Key: "0000000000000000", Raw: recordRaw}},
	}
	store, err := publicationstate.Open(directory, binding)
	require.NoError(t, err)
	proposal, err := store.Prepare(context.Background(), publicationstate.ModeFirstUse, observation, packed.Payload)
	require.NoError(t, err)
	floor, err := store.Accept(
		context.Background(),
		publicationstate.ModeFirstUse,
		proposal.StateToken,
		observation,
		packed.Payload,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	return store, floor
}

func requireNoPositionIdentifiers(t *testing.T, output string, binding publicationstate.Binding) {
	t.Helper()
	assert.NotContains(t, output, binding.AccountDID, "output contains the account DID")
	assert.NotContains(t, output, hex.EncodeToString(binding.Vault[:]), "output contains the vault fingerprint")
	assert.NotContains(t, output, "publication.db", "output contains the store file name")
}

func TestPositionStatusRefusesWithTypedTripleOnly(t *testing.T) {
	tests := []struct {
		name   string
		reason string
		build  func(t *testing.T, directory string)
	}{
		{name: "absent store", reason: "schema/inspect/position_absent", build: func(*testing.T, string) {}},
		{name: "unsafe directory", reason: "storage/inspect/io", build: func(t *testing.T, directory string) {
			require.NoError(t, os.Chmod(directory, 0o755))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := positionTestDirectory(t)
			test.build(t, directory)
			binding := positionTestBinding()
			var stdout, stderr bytes.Buffer
			code := Run(
				[]string{
					"position",
					"status",
					"--did",
					binding.AccountDID,
					"--vault",
					hex.EncodeToString(binding.Vault[:]),
				},
				&stdout,
				&stderr,
			)
			require.Equal(t, 3, code, "exit code")
			assert.Empty(t, stdout.String(), "unexpected stdout")
			assert.Equal(t, "dottie: publication state: "+test.reason+"\n", stderr.String(), "stderr")
			requireNoPositionIdentifiers(t, stderr.String(), binding)
			assert.NotContains(t, stderr.String(), directory, "stderr contains the store path")
			entries, err := os.ReadDir(directory)
			require.NoError(t, err)
			assert.Empty(t, entries, "refusal created store files")
		})
	}
}

func TestPositionStatusReportsEmptyFloor(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, err := publicationstate.Open(directory, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	before, err := os.ReadDir(directory)
	require.NoError(t, err)
	var stdout, stderr bytes.Buffer
	code := Run(
		[]string{"position", "status", "--did", binding.AccountDID, "--vault", hex.EncodeToString(binding.Vault[:])},
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code, "exit code")
	assert.Equal(t, "position: empty\n", stdout.String(), "stdout")
	assert.Empty(t, stderr.String(), "stderr")
	requireNoPositionIdentifiers(t, stdout.String(), binding)
	after, err := os.ReadDir(directory)
	require.NoError(t, err)
	assert.Equal(t, before, after, "inspection changed the store directory")
}

func TestPositionStatusReportsAcceptedFloorWithoutLeakingIdentifiers(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, floor := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	require.Equal(t, uint64(1), floor.Revision)
	require.Equal(t, uint64(1), floor.Generation)
	require.Equal(t, uint64(0), floor.Sequence)
	require.Equal(t, publicationstate.ProvenanceFirst, floor.Provenance)
	before, err := os.ReadDir(directory)
	require.NoError(t, err)
	var stdout, stderr bytes.Buffer
	code := Run(
		[]string{"position", "status", "--did", binding.AccountDID, "--vault", hex.EncodeToString(binding.Vault[:])},
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code, "exit code")
	assert.Equal(t, "position: revision=1 generation=1 provenance=first sequence=0\n", stdout.String(), "stdout")
	assert.Empty(t, stderr.String(), "stderr")
	requireNoPositionIdentifiers(t, stdout.String(), binding)
	assert.NotContains(t, stdout.String(), "at://", "stdout contains the repository")
	assert.NotContains(t, stdout.String(), filepath.Dir(directory), "stdout contains a path")
	after, err := os.ReadDir(directory)
	require.NoError(t, err)
	assert.Equal(t, before, after, "inspection changed the store directory")
}

func TestPositionStatusRefusesFreshInstallAsAbsent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	directory := paths.PublicationStateDir()
	var stdout, stderr strings.Builder
	code := runPosition(
		[]string{"status", "--did", positionTestDID, "--vault", "091123" + strings.Repeat("00", 29)},
		&stdout,
		&stderr,
		os.Getenv,
		unusedPositionKeyring(t),
	)
	assert.Equal(t, 3, code)
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), "schema/inspect/position_absent")
	assert.NotContains(t, stderr.String(), positionTestDID)
	_, statErr := os.Lstat(directory)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "inspection created the store directory")
}

func TestPositionStatusHelpNamesTheNestedCommand(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var stdout, stderr strings.Builder
	code := runPosition([]string{"status", "--help"}, &stdout, &stderr, os.Getenv, unusedPositionKeyring(t))
	assert.Equal(t, 0, code)
	assert.Contains(t, stdout.String(), "dottie position status")
}

func TestPositionStatusRefusesUsageFaults(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	vaultHex := hex.EncodeToString(binding.Vault[:])
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown flag", args: []string{"position", "status", "--device-id", "laptop", "--vault", vaultHex}},
		{name: "malformed did", args: []string{"position", "status", "--did", "not-a-did", "--vault", vaultHex}},
		{
			name: "malformed vault",
			args: []string{"position", "status", "--did", binding.AccountDID, "--vault", "Bad Alias"},
		},
		{
			name: "zero vault",
			args: []string{
				"position",
				"status",
				"--did",
				binding.AccountDID,
				"--vault",
				hex.EncodeToString(make([]byte, 32)),
			},
		},
		{
			name: "positional argument",
			args: []string{"position", "status", "--did", binding.AccountDID, "--vault", vaultHex, "extra"},
		},
		{name: "missing subcommand", args: []string{"position"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(test.args, &stdout, &stderr)
			require.Equal(t, 2, code, "exit code")
			assert.Empty(t, stdout.String(), "unexpected stdout")
			assert.Contains(t, stderr.String(), "usage:", "stderr")
			entries, err := os.ReadDir(directory)
			require.NoError(t, err)
			assert.Empty(t, entries, "usage fault created store files")
		})
	}
}

func TestPositionStatusRefusesHeldWriterAndKeepsItUsable(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	vaultHex := hex.EncodeToString(binding.Vault[:])
	var stdout, stderr bytes.Buffer
	code := Run([]string{"position", "status", "--did", binding.AccountDID, "--vault", vaultHex}, &stdout, &stderr)
	require.Equal(t, 3, code, "exit code while the writer holds the store")
	assert.Empty(t, stdout.String(), "unexpected stdout")
	assert.Equal(t, "dottie: publication state: locked/inspect/locked\n", stderr.String(), "stderr")
	requireNoPositionIdentifiers(t, stderr.String(), binding)
	require.NoError(t, store.Close())
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"position", "status", "--did", binding.AccountDID, "--vault", vaultHex}, &stdout, &stderr)
	require.Equal(t, 0, code, "exit code after the writer released the store")
	assert.Equal(t, "position: revision=1 generation=1 provenance=first sequence=0\n", stdout.String(), "stdout")
	assert.Empty(t, stderr.String(), "stderr")
}

func TestPositionStatusResolvesVaultFromRecordedBinding(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	var resolved, resolvedErr bytes.Buffer
	code := Run([]string{"position", "status", "--did", binding.AccountDID}, &resolved, &resolvedErr)
	require.Equal(t, 0, code, "exit code without --vault")
	assert.Empty(t, resolvedErr.String(), "stderr without --vault")
	assert.Equal(
		t,
		"position: revision=1 generation=1 provenance=first sequence=0\n",
		resolved.String(),
		"stdout without --vault",
	)
	var explicit, explicitErr bytes.Buffer
	code = Run(
		[]string{"position", "status", "--did", binding.AccountDID, "--vault", hex.EncodeToString(binding.Vault[:])},
		&explicit,
		&explicitErr,
	)
	require.Equal(t, 0, code, "exit code with --vault")
	assert.Empty(t, explicitErr.String(), "stderr with --vault")
	assert.Equal(t, explicit.String(), resolved.String(), "resolved output differs from the explicit vault output")
	requireNoPositionIdentifiers(t, resolved.String(), binding)
}

func TestPositionStatusUsesExplicitVaultOverride(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	other := binding
	other.Vault = [32]byte{0x0a, 0x22, 0x34}
	var stdout, stderr bytes.Buffer
	code := Run(
		[]string{"position", "status", "--did", binding.AccountDID, "--vault", hex.EncodeToString(other.Vault[:])},
		&stdout,
		&stderr,
	)
	require.Equal(t, 3, code, "exit code for an override that differs from the binding")
	assert.Empty(t, stdout.String(), "unexpected stdout")
	assert.Equal(t, "dottie: publication state: schema/inspect/position_absent\n", stderr.String(), "stderr")
	requireNoPositionIdentifiers(t, stderr.String(), binding)
}

func TestPositionStatusRefusesAbsentBindingWithoutVault(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	var stdout, stderr strings.Builder
	code := runPosition(
		[]string{"status", "--did", positionTestDID},
		&stdout,
		&stderr,
		os.Getenv,
		unusedPositionKeyring(t),
	)
	require.Equal(t, 3, code, "exit code")
	assert.Empty(t, stdout.String(), "unexpected stdout")
	assert.Equal(t, "dottie: publication state: schema/inspect/position_absent\n", stderr.String(), "stderr")
	assert.NotContains(t, stderr.String(), positionTestDID, "stderr contains the account DID")
	_, statErr := os.Lstat(paths.PublicationStateDir())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "inspection created the store directory")
}

func TestPositionStatusRefusesRecordedBindingOfAnotherAccount(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	const otherDID = "did:plc:zyxwvutsrqponmlkjihgfedc"
	var stdout, stderr bytes.Buffer
	code := Run([]string{"position", "status", "--did", otherDID}, &stdout, &stderr)
	require.Equal(t, 3, code, "exit code")
	assert.Empty(t, stdout.String(), "unexpected stdout")
	assert.Equal(t, "dottie: no local publication position is recorded for this account\n", stderr.String(), "stderr")
	assert.NotContains(t, stderr.String(), otherDID, "stderr contains the requested account DID")
	requireNoPositionIdentifiers(t, stderr.String(), binding)
}

func positionSessionKeyring(t *testing.T, dids ...string) accountKeyringFactory {
	t.Helper()
	keyring := newMemoryOAuthKeyring()
	for _, did := range dids {
		seedCLISessionDID(t, keyring, did, atproto.SessionStateUsable)
	}
	return func() (accountKeyring, error) { return keyring, nil }
}

func unusedPositionKeyring(t *testing.T) accountKeyringFactory {
	t.Helper()
	return func() (accountKeyring, error) {
		require.FailNow(t, "position status opened the account keyring for an explicit --did")
		return nil, errors.New("the account keyring must not be opened")
	}
}

func runPositionForTest(t *testing.T, openKeyring accountKeyringFactory, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	exitCode := 0
	command := newPositionCommand(
		&stdout,
		&stderr,
		&exitCode,
		os.Getenv,
		productionAccountDIDSource(openKeyring, os.Getenv),
	)
	ctx := context.Background()
	if err := command.Run(ctx, append([]string{"dottie"}, args...)); err != nil && exitCode == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return exitCode, stdout.String(), stderr.String()
}

func TestPositionStatusResolvesTheOnlyAuthorisedSessionWhenDIDIsOmitted(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	code, stdout, stderr := runPositionForTest(t, positionSessionKeyring(t, binding.AccountDID), "status")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(
		t,
		"account: "+binding.AccountDID+" (resolved from the only authorised session; --did was omitted)\nposition: revision=1 generation=1 provenance=first sequence=0\n",
		stdout,
	)
}

func TestPositionStatusUsesConfiguredDefaultDIDWithMultipleSessions(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	current := config.Default()
	current.DefaultDID = binding.AccountDID
	require.NoError(t, writeCLIConfig(paths, current))
	other := "did:plc:zyxwvutsrqponmlkjihgfedc"
	code, stdout, stderr := runPositionForTest(t, positionSessionKeyring(t, other, binding.AccountDID), "status")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(
		t,
		"account: "+binding.AccountDID+" (resolved from the configured default; --did was omitted)\nposition: revision=1 generation=1 provenance=first sequence=0\n",
		stdout,
	)
}

func TestPositionStatusResolvesTheHandleSelector(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	var stdout, stderr bytes.Buffer
	exitCode := 0
	command := newPositionCommand(
		&stdout,
		&stderr,
		&exitCode,
		os.Getenv,
		func(_ context.Context, handle string) (accountDIDSelection, error) {
			assert.Equal(t, "example.test", handle)
			return accountDIDSelection{DID: binding.AccountDID}, nil
		},
	)
	err := command.Run(context.Background(), []string{"dottie", "status", "--handle", "example.test"})
	require.NoError(t, err, stderr.String())
	assert.Equal(t, 0, exitCode)
	assert.Empty(t, stderr.String())
	assert.Equal(t, "position: revision=1 generation=1 provenance=first sequence=0\n", stdout.String())
}

func TestPositionStatusRefusesWhenNoAccountIsAuthorisedAndDIDIsOmitted(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	code, stdout, stderr := runPositionForTest(t, positionSessionKeyring(t), "status")
	require.Equal(t, 3, code)
	assert.Empty(t, stdout)
	assert.Equal(
		t,
		"dottie: position status refused: no account is authorised locally; run dottie account login --handle HANDLE, or pass --did DID or --handle HANDLE\n",
		stderr,
	)
	_, statErr := os.Lstat(paths.PublicationStateDir())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the refusal created the store directory")
}

func TestPositionStatusRefusesTwoAuthorisedSessionsWithoutDID(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	other := "did:plc:zyxwvutsrqponmlkjihgfedc"
	code, stdout, stderr := runPositionForTest(t, positionSessionKeyring(t, positionTestDID, other), "status")
	require.Equal(t, 3, code)
	assert.Empty(t, stdout)
	assert.Equal(
		t,
		"dottie: position status refused: 2 accounts are authorised locally; --did or --handle is required to choose the account this command acts on\n",
		stderr,
	)
	_, statErr := os.Lstat(paths.PublicationStateDir())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the refusal created the store directory")
}

func TestPositionStatusInspectsTheExplicitDIDWithoutConsultingSessions(t *testing.T) {
	directory := positionTestDirectory(t)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	code, stdout, stderr := runPositionForTest(
		t,
		positionSessionKeyring(t, "did:plc:zyxwvutsrqponmlkjihgfedc"),
		"status",
		"--did",
		binding.AccountDID,
	)
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "position: revision=1 generation=1 provenance=first sequence=0\n", stdout)
}

func TestPositionStatusRefusesWhenTheStoredSessionsCannotBeListed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	keyring := newMemoryOAuthKeyring()
	keyring.loadErr = platform.ErrKeyringLocked
	code, stdout, stderr := runPositionForTest(t, func() (accountKeyring, error) { return keyring, nil }, "status")
	require.Equal(t, 3, code)
	assert.Empty(t, stdout)
	assert.Equal(
		t,
		"dottie: position status refused: the stored account sessions cannot be listed; pass --did DID\n",
		stderr,
	)
}

func TestPositionStatusListsEveryLocalVaultWithAliases(t *testing.T) {
	directory := positionTestDirectory(t)
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	first := positionTestBinding()
	firstStore, _ := newPositionFloorStore(t, directory, first)
	require.NoError(t, firstStore.Close())
	second := first
	second.Vault = [32]byte{0x77}
	secondDirectory := paths.PublicationStateDirFor(second.Vault)
	require.NoError(t, os.MkdirAll(secondDirectory, 0o700))
	require.NoError(t, os.Chmod(secondDirectory, 0o700))
	secondStore, _ := newPositionFloorStore(t, secondDirectory, second)
	require.NoError(t, secondStore.Close())
	stateStore, err := state.Open(paths)
	require.NoError(t, err)
	require.NoError(t, stateStore.PutVaultSelection(context.Background(), state.VaultSelection{
		Vault: first.Vault, DeviceID: "device-a", RecordedAt: 1,
		Alias: "main", AccountDID: first.AccountDID,
	}))
	require.NoError(t, stateStore.PutVaultSelection(context.Background(), state.VaultSelection{
		Vault: second.Vault, DeviceID: "device-b", RecordedAt: 2,
		Alias: "work", AccountDID: second.AccountDID,
	}))
	require.NoError(t, stateStore.Close())

	var stdout, stderr bytes.Buffer
	code := Run([]string{"position", "status", "--did", first.AccountDID}, &stdout, &stderr)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "position: vault="+hex.EncodeToString(first.Vault[:])+" alias=main")
	assert.Contains(t, stdout.String(), "position: vault="+hex.EncodeToString(second.Vault[:])+" alias=work")
	assert.NotContains(t, stdout.String(), directory, "stdout contains an absolute state path")
	assert.Empty(t, stderr.String())
}

func TestPositionStatusResolvesALocalAlias(t *testing.T) {
	directory := positionTestDirectory(t)
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	stateStore, err := state.Open(paths)
	require.NoError(t, err)
	require.NoError(t, stateStore.PutVaultSelection(context.Background(), state.VaultSelection{
		Vault: binding.Vault, DeviceID: "device-a", RecordedAt: 1,
		Alias: "main", AccountDID: binding.AccountDID,
	}))
	require.NoError(t, stateStore.Close())

	var stdout, stderr bytes.Buffer
	code := Run(
		[]string{"position", "status", "--did", binding.AccountDID, "--vault", "main"},
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(t, "position: revision=1 generation=1 provenance=first sequence=0\n", stdout.String())
}

func TestPositionStatusRefusesAnUnknownAlias(t *testing.T) {
	directory := positionTestDirectory(t)
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	binding := positionTestBinding()
	store, _ := newPositionFloorStore(t, directory, binding)
	require.NoError(t, store.Close())
	stateStore, err := state.Open(paths)
	require.NoError(t, err)
	require.NoError(t, stateStore.Close())

	var stdout, stderr bytes.Buffer
	code := Run(
		[]string{"position", "status", "--did", binding.AccountDID, "--vault", "missing"},
		&stdout,
		&stderr,
	)
	require.Equal(t, 3, code)
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), "no local vault records the alias")
}

func configurePullTestSettingsTarget(t *testing.T, fixture *pullTestFixture) config.Target {
	t.Helper()
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance"})
	require.NoError(t, err)
	target := config.Target{
		ID: "desktop", Source: model.SourceGNOME, Mode: config.Review, GNOMEPolicy: &policy,
	}
	snapshot, err := service.FileConfigPort{Paths: fixture.paths}.Snapshot(t.Context())
	require.NoError(t, err)
	_, err = service.FileConfigPort{Paths: fixture.paths}.Update(
		t.Context(),
		snapshot.Token,
		func(current config.Config) (config.Config, error) {
			current.Targets = append(current.Targets, target)
			return current, nil
		},
	)
	require.NoError(t, err)
	return target
}

func TestPullAppliesFilesWhileASettingsTargetIsConfigured(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	configurePullTestSettingsTarget(t, fixture)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	require.Contains(t, stdout.String(), "pull: first-use\n")
	token := pullTestConfirmation(t, stdout.String())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "pull: applied changes=1")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err, "a configured settings target blocked the files half")
	assert.Equal(t, pullTestBaseContent, string(content))
	assert.Equal(t, uint64(1), fixture.acceptedFloor(t).Revision)
}

func TestPullReportsAConfiguredTargetThePositionDoesNotName(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	configurePullTestSettingsTarget(t, fixture)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "target desktop is configured but the published position does not name it")
	assert.Contains(t, stdout.String(), "apply: changes=1")
}

func TestPullAppliesASingleEntriesHeadBesideAConfiguredSettingsTarget(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	configurePullTestSettingsTarget(t, fixture)
	content := []byte("synthetic single entries content")
	entries := []publication.SnapshotEntry{fixtureEntryForCLI(t, "init.lua", content, 0o600)}
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationID: [16]byte{0x62, 0x51},
		Segments: []publication.SnapshotSegment{{
			Target: model.Target{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
			},
			Form: publication.SegmentFormEntries, Entries: entries,
		}},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationSeq: 0, SnapshotCID: recordCID,
	})
	require.NoError(t, err)
	reader := &pullTestReader{
		view: publicationstate.SuppliedRepositoryView{
			Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
			SuppliedContext: fixture.context, Head: head,
			Snapshots: []publicationstate.SnapshotBlock{{Key: key, Raw: raw}},
		},
		entries: map[string][]byte{string(entries[0].Blob.CID): content},
	}

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "target desktop is configured but the published position does not name it")
	assert.NotContains(t, stdout, "pull: adoption only", "a settings target was offered an adoption token")
	token := pullTestConfirmation(t, stdout)
	code, _, stderr = runPullFileSetStep(
		t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	)
	require.Equal(t, 0, code, stderr)
	written, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, content, written)
}

func TestPullAdoptionRefusesARootThatWouldRepublishADifferentDescriptor(t *testing.T) {
	paths, _ := cliEnvironment(t)
	publishedRoot := filepath.Join(paths.Home, ".config", "nvim")
	require.NoError(t, os.MkdirAll(publishedRoot, 0o700))
	paths.ConfigHome = filepath.Join(paths.Home, ".config")
	sources := pullApplySources{Paths: paths, Configuration: config.Default()}
	published := model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: ".config/nvim", Kind: model.SelectionDirectory},
	}

	_, err := pullAdoptFilesTarget(sources, published)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "republished under a different root")

	paths.ConfigHome = filepath.Join(paths.ConfigHome, "unrelated")
	require.NoError(t, os.MkdirAll(paths.ConfigHome, 0o700))
	sources.Paths = paths
	adopted, err := pullAdoptFilesTarget(sources, published)
	require.NoError(t, err, "a round-tripping descriptor was refused")
	require.NotNil(t, adopted.Root)
	assert.Equal(t, model.RootHome, adopted.Root.Base)
	assert.Equal(t, ".config/nvim", adopted.Root.Path)
}

func TestPullRefusesAConfiguredTargetThePositionPublishedAtAnotherRoot(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	published := model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	}
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{published},
		Entries: []model.Entry{{
			TargetID: "files",
			File: &model.FileEntry{
				Path: "kept.conf", State: model.FilePresent, Kind: model.FileRegular,
				Content: []byte("kept"), Mode: 0o600,
			},
		}},
	}
	packed, err := packed.Pack(snapshot)
	require.NoError(t, err)
	cid, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationID: [16]byte{0x7a, 0x01},
		Segments: []publication.SnapshotSegment{{
			Target: published, Form: publication.SegmentFormPacked,
			Blob: publication.BlobReference{
				CID: cid, Size: uint64(len(packed.Payload)), MIMEType: publication.SnapshotBlobMIMEType,
			},
		}},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationSeq: 0, SnapshotCID: recordCID,
	})
	require.NoError(t, err)
	reader := &pullTestReader{
		view: publicationstate.SuppliedRepositoryView{
			Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
			SuppliedContext: fixture.context, Head: head,
			Snapshots: []publicationstate.SnapshotBlock{{Key: key, Raw: raw}},
		},
		entries: map[string][]byte{string(cid): packed.Payload},
	}

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code, stdout)
	assert.Contains(t, stderr, "files:home/config")
	assert.Contains(t, stderr, "files:home/other")
	assert.NotContains(t, stdout, "confirmation: ", "a rebind printed a confirmation token")
	require.NoFileExists(t, fixture.targetPath("kept.conf"))
}

func TestPullAdoptionPropagatesADescriptorRefusal(t *testing.T) {
	paths, _ := cliEnvironment(t)
	publishedRoot := filepath.Join(paths.Home, ".config", "nvim")
	require.NoError(t, os.MkdirAll(publishedRoot, 0o700))
	paths.ConfigHome = filepath.Join(paths.Home, ".config")
	sources := pullApplySources{Paths: paths, Configuration: config.Default()}
	material := pullApplyMaterial{Targets: []model.Target{{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: ".config/nvim", Kind: model.SelectionDirectory},
	}}}

	_, _, _, err := pullAdoptPublishedTargets(sources, material, pullApplyPlanRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "would be republished under a different root")
	assert.Contains(t, err.Error(), "xdg-config/nvim")
}
