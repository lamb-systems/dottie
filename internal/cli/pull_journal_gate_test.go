package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

func publicationJournalDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	return directory
}

func TestPullSettingsApplyRefusalBlocksAConfiguredPublishedSettingsTarget(t *testing.T) {
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance"})
	require.NoError(t, err)
	files := config.Target{
		ID: "files", Source: model.SourceFiles, Mode: config.Review,
		Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
	settings := config.Target{
		ID: "desktop", Source: model.SourceGNOME, Mode: config.Review, GNOMEPolicy: &policy,
	}
	material := pullApplyMaterial{Targets: []model.Target{
		{
			ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		},
		{ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion},
	}}
	filesOnly := config.Config{Version: config.Version, Targets: []config.Target{files}}
	require.NoError(t, pullSettingsApplyRefusal(pullApplyPlanRequest{}, filesOnly, material, pullApplySources{}))

	withSettings := config.Config{Version: config.Version, Targets: []config.Target{files, settings}}
	err = pullSettingsApplyRefusal(pullApplyPlanRequest{}, withSettings, material, pullApplySources{})
	require.Error(t, err)
	var exitErr urfave.ExitCoder
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 3, exitErr.ExitCode())
	assert.Contains(t, err.Error(), "desktop")
	assert.Contains(t, err.Error(), "cannot apply settings")

	require.NoError(t, pullSettingsApplyRefusal(
		pullApplyPlanRequest{}, withSettings, material,
		pullApplySources{Settings: &settingsTestBackendStub{}},
	))
}

func TestPullProjectionBaseEntriesRefusesAReplacedPublishedTarget(t *testing.T) {
	first := model.Target{
		ID: "first", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "first", Kind: model.SelectionDirectory},
	}
	second := model.Target{
		ID: "second", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "second", Kind: model.SelectionDirectory},
	}
	material := pullApplyMaterial{
		Targets: []model.Target{second},
		Base:    model.Snapshot{Version: model.SnapshotVersion, Targets: []model.Target{first}},
	}
	_, _, err := pullProjectionBaseEntries(material)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "replaced target first with second")

	material.Targets = []model.Target{first}
	entries, ok, err := pullProjectionBaseEntries(material)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Empty(t, entries)

	material.Base = model.Snapshot{Version: model.SnapshotVersion}
	_, ok, err = pullProjectionBaseEntries(material)
	require.NoError(t, err)
	assert.False(t, ok, "a base without the published target was used as a predecessor")

	material.Base = model.Snapshot{Version: model.SnapshotVersion, Targets: []model.Target{first}}
	moved := first
	moved.Root = &model.FileRoot{Base: model.RootHome, Path: "moved", Kind: model.SelectionDirectory}
	material.Base.Targets = []model.Target{moved}
	_, _, err = pullProjectionBaseEntries(material)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "different root")
}

func TestPullProjectionBaseEntriesSelectsTheHeadIdentityFromAMixedBase(t *testing.T) {
	first := model.Target{
		ID: "first", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "first", Kind: model.SelectionDirectory},
	}
	second := model.Target{
		ID: "second", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "second", Kind: model.SelectionDirectory},
	}
	material := pullApplyMaterial{
		Targets: []model.Target{second},
		Base: model.Snapshot{
			Version: model.SnapshotVersion,
			Targets: []model.Target{first, second},
			Entries: []model.Entry{
				{
					TargetID: "first",
					File: &model.FileEntry{
						Path: "kept.conf", State: model.FilePresent, Kind: model.FileRegular,
						Content: []byte("sentinel"), Mode: 0o600,
					},
				},
				{
					TargetID: "second",
					File: &model.FileEntry{
						Path: "second.conf", State: model.FilePresent, Kind: model.FileRegular,
						Content: []byte("second"), Mode: 0o600,
					},
				},
			},
		},
	}
	entries, ok, err := pullProjectionBaseEntries(material)
	require.NoError(t, err)
	require.True(t, ok)
	require.Len(t, entries, 1, "the predecessor came from the wrong target")
	assert.Equal(t, "second.conf", entries[0].Path)
}

func TestPullApplyJournalGuardSettlesAnInterruptedApply(t *testing.T) {
	directory := publicationJournalDirectory(t)
	root := filepath.Join(t.TempDir(), "tree")
	require.NoError(t, os.Mkdir(root, 0o700))
	destination := filepath.Join(root, "note.ini")
	require.NoError(t, os.WriteFile(destination, []byte("done"), 0o600))
	info, err := os.Lstat(root)
	require.NoError(t, err)
	anchor, ok := publicationstate.NewJournalAnchor(root, info)
	require.True(t, ok)

	journal, err := publicationstate.OpenJournal(directory)
	require.NoError(t, err)
	postimage := publicationstate.ObservedJournalFile([]byte("done"))
	postimage.Mode = 0o600
	_, err = journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: [32]byte{0x31}, Operation: "apply", DestinationDir: root, DestinationPath: "note.ini",
		Anchor: anchor, Postimage: postimage,
	})
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	guard, err := openPullApplyJournalGuard(context.Background(), nil, directory, "pull")
	require.NoError(t, err)
	resolved, err := guard.resolve(context.Background(), "pull", 0, nil)
	require.NoError(t, err)
	assert.Equal(t, int64(1), resolved)
	guard.Close()

	live, err := publicationstate.LiveJournalRows(directory)
	require.NoError(t, err)
	assert.Equal(t, int64(0), live)
}

func TestPullApplyJournalGuardRefusesAnIndeterminateApply(t *testing.T) {
	directory := publicationJournalDirectory(t)
	root := filepath.Join(t.TempDir(), "tree")
	require.NoError(t, os.Mkdir(root, 0o700))
	destination := filepath.Join(root, "note.ini")
	require.NoError(t, os.WriteFile(destination, []byte("third"), 0o600))
	info, err := os.Lstat(root)
	require.NoError(t, err)
	anchor, ok := publicationstate.NewJournalAnchor(root, info)
	require.True(t, ok)

	journal, err := publicationstate.OpenJournal(directory)
	require.NoError(t, err)
	preimage := publicationstate.ObservedJournalFile([]byte("before"))
	preimage.Mode = 0o600
	postimage := publicationstate.ObservedJournalFile([]byte("done"))
	postimage.Mode = 0o600
	_, err = journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: [32]byte{0x32}, Operation: "apply", DestinationDir: root, DestinationPath: "note.ini",
		Anchor: anchor, Preimage: &preimage, PreimageBytes: []byte("before"), Postimage: postimage,
	})
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	guard, err := openPullApplyJournalGuard(context.Background(), nil, directory, "pull")
	require.NoError(t, err)
	defer guard.Close()
	_, err = guard.resolve(context.Background(), "pull", 0, nil)
	require.Error(t, err)
	var exitErr urfave.ExitCoder
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 4, exitErr.ExitCode())
	assert.Contains(t, err.Error(), "unresolved")

	live, liveErr := publicationstate.LiveJournalRows(directory)
	require.NoError(t, liveErr)
	assert.Equal(t, int64(1), live, "the unresolved row was retired")

	content, readErr := os.ReadFile(destination)
	require.NoError(t, readErr)
	assert.Equal(t, "third", string(content), "an indeterminate apply mutated the destination")
}

func TestPullApplyJournalGuardRefusesARowSeenAheadOfTheFloor(t *testing.T) {
	directory := publicationJournalDirectory(t)
	root := filepath.Join(t.TempDir(), "tree")
	require.NoError(t, os.Mkdir(root, 0o700))
	destination := filepath.Join(root, "note.ini")
	require.NoError(t, os.WriteFile(destination, []byte("done"), 0o600))
	info, err := os.Lstat(root)
	require.NoError(t, err)
	anchor, ok := publicationstate.NewJournalAnchor(root, info)
	require.True(t, ok)

	journal, err := publicationstate.OpenJournal(directory)
	require.NoError(t, err)
	postimage := publicationstate.ObservedJournalFile([]byte("done"))
	postimage.Mode = 0o600
	_, err = journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: [32]byte{0x33}, Operation: "apply", DestinationDir: root, DestinationPath: "note.ini",
		Anchor: anchor, Postimage: postimage, SeenFloorRevision: 4,
	})
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	guard, err := openPullApplyJournalGuard(context.Background(), nil, directory, "pull")
	require.NoError(t, err)
	defer guard.Close()
	_, err = guard.resolve(context.Background(), "pull", 2, nil)
	require.Error(t, err)
	var exitErr urfave.ExitCoder
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 4, exitErr.ExitCode())
	assert.Contains(t, err.Error(), "unresolved")
}

func TestPullApplyJournalGuardRefusesASecondOpenUntilClose(t *testing.T) {
	directory := publicationJournalDirectory(t)
	first, err := openPullApplyJournalGuard(context.Background(), nil, directory, "pull")
	require.NoError(t, err)
	defer first.Close()
	_, err = openPullApplyJournalGuard(context.Background(), nil, directory, "pull")
	require.Error(t, err, "a second run acquired the apply journal while the first held it")
	assert.Contains(t, err.Error(), "the apply journal cannot be opened (locked)")
	first.Close()

	second, err := openPullApplyJournalGuard(context.Background(), nil, directory, "pull")
	require.NoError(t, err)
	second.Close()
}

func TestPullRefusesAnAcceptanceWhileAnApplyIsUnresolved(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	root := filepath.Join(fixture.paths.Home, "config")
	destination := filepath.Join(root, "init.lua")
	require.NoError(t, os.WriteFile(destination, []byte(pullTestBaseContent), 0o600))

	info, err := os.Lstat(root)
	require.NoError(t, err)
	anchor, ok := publicationstate.NewJournalAnchor(root, info)
	require.True(t, ok)
	stateDirectory := fixture.paths.PublicationStateDir()
	require.NoError(t, os.MkdirAll(stateDirectory, 0o700))
	require.NoError(t, os.Chmod(stateDirectory, 0o700))
	store, err := publicationstate.Open(stateDirectory, fixture.binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	journal, err := publicationstate.OpenJournal(stateDirectory)
	require.NoError(t, err)
	preimage := publicationstate.ObservedJournalFile([]byte("before"))
	preimage.Mode = 0o600
	postimage := publicationstate.ObservedJournalFile([]byte("after"))
	postimage.Mode = 0o600
	interrupted := publicationstate.ObservedJournalFile([]byte(pullTestBaseContent))
	require.NotEqual(t, interrupted.Digest, preimage.Digest)
	require.NotEqual(t, interrupted.Digest, postimage.Digest)
	_, err = journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: fixture.binding.Vault, Operation: "apply", DestinationDir: root, DestinationPath: "init.lua",
		Anchor: anchor, Preimage: &preimage, PreimageBytes: []byte("before"), Postimage: postimage,
	})
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	require.Contains(t, stdout.String(), "acceptance only")
	token := pullTestConfirmation(t, stdout.String())

	rows, err := publicationstate.LiveJournalRows(stateDirectory)
	require.NoError(t, err)
	assert.Equal(t, int64(1), rows, "the preview mutated the journal")

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 4, code, stdout.String())
	assert.Contains(t, stderr.String(), "an interrupted apply is unresolved")
	inspection, err := publicationstate.Inspect(
		context.Background(),
		fixture.paths.PublicationStateDir(),
		fixture.binding,
	)
	require.NoError(t, err)
	assert.False(t, inspection.Present, "the floor advanced past an unresolved apply")

	content, err := os.ReadFile(destination)
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "an unresolved apply was rewritten")
}

func TestPullRefusesAMixedPredecessorReplacedByASingleEntriesHead(t *testing.T) {
	first := model.Target{
		ID: "first", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
	second := model.Target{
		ID: "second", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	}
	base := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{first, second},
		Entries: []model.Entry{
			{
				TargetID: "first",
				File: &model.FileEntry{
					Path: "sentinel.conf", State: model.FilePresent, Kind: model.FileRegular,
					Content: []byte("sentinel"), Mode: 0o600,
				},
			},
			{
				TargetID: "second",
				File: &model.FileEntry{
					Path: "second.conf", State: model.FilePresent, Kind: model.FileRegular,
					Content: []byte("second"), Mode: 0o600,
				},
			},
		},
	}
	material := pullApplyMaterial{
		Targets: []model.Target{second},
		Base:    base,
	}
	entries, ok, err := pullProjectionBaseEntries(material)
	require.NoError(t, err)
	require.True(t, ok)
	require.Len(t, entries, 1)
	assert.Equal(t, "second.conf", entries[0].Path, "the projection used the predecessor of another target")

	material.Targets = []model.Target{{
		ID: "replacement", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}}
	_, _, err = pullProjectionBaseEntries(material)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "replaced target")
	assert.NotContains(t, err.Error(), "sentinel")
}

type settingsTestBackendStub struct{}

func (settingsTestBackendStub) Observe(
	context.Context,
	model.EntryKey,
) (syncengine.SettingValue, error) {
	return syncengine.SettingValue{}, nil
}

func (settingsTestBackendStub) Canonicalize(
	context.Context,
	model.EntryKey,
	string,
	string,
) (syncengine.SettingValue, error) {
	return syncengine.SettingValue{}, nil
}

func (settingsTestBackendStub) Set(context.Context, model.EntryKey, string, string) error {
	return nil
}

func (settingsTestBackendStub) Reset(context.Context, model.EntryKey) error { return nil }

type pullMutatingWriter struct {
	target *bytes.Buffer
	mutate func()
	once   sync.Once
}

func (writer *pullMutatingWriter) Write(data []byte) (int, error) {
	writer.once.Do(writer.mutate)
	return writer.target.Write(data)
}

func lastErrorMessage(output string) string {
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1] + "\n"
}

func TestPullNonInteractiveBootstrapsAnEmptyMachine(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Contains(t, stderr.String(), "pull: review skipped by --non-interactive\n", "the review header")
	assert.Contains(t, stderr.String(), "adopt: create target files", "the proposed adoption")
	assert.Contains(t, stderr.String(), "apply: write init.lua", "the proposed write")
	assert.NotContains(t, stdout.String(), "apply: write init.lua", "the review reached stdout")
	assert.NotContains(t, stdout.String()+stderr.String(), "confirmation:", "a token was printed")
	assert.Contains(t, stdout.String(), "adopt: created target files", "the created target")
	assert.Contains(t, stdout.String(), "pull: applied changes=", "the apply report")
	assert.Contains(t, stdout.String(), "floor: revision=", "the accepted floor")

	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "the published file content")

	loaded, err := config.Load(fixture.paths)
	require.NoError(t, err)
	require.Len(t, loaded.Targets, 1, "the adopted target set")
	assert.Equal(t, "files", loaded.Targets[0].ID, "the adopted target id")
	assert.Equal(t, config.Review, loaded.Targets[0].ModeOrDefault(loaded.Defaults), "the adopted target mode")
}

func TestPullNonInteractiveWritesTheReviewToStderrOnly(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Contains(t, stderr.String(), "apply: write init.lua", "the review on stderr")
	assert.NotContains(t, stdout.String(), "apply: ", "the review reached stdout")
	assert.NotContains(t, stdout.String()+stderr.String(), "confirmation:", "a token was printed")
	assert.NotContains(t, stderr.String(), "adopt: create", "an established machine proposed an adoption")
	assert.Contains(t, stdout.String(), "pull: applied changes=1", "the apply report")

	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestRemoteContent, string(content), "the applied content")
}

func TestPullNonInteractiveRefusesToDeleteALocalFile(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.viewFromEntries(t, nil)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	deletion := "dottie: pull refused: the plan deletes 1 local file(s) and --non-interactive never applies " +
		"a delete; re-run dottie pull without the flag, review it, then confirm; " +
		"no target, file, setting or floor changed\n"
	assert.Equal(t, deletion, lastErrorMessage(stderr.String()), "the delete refusal")
	assert.Contains(t, stderr.String(), "apply: delete init.lua", "the refused plan was printed")
	require.FileExists(t, fixture.targetPath("init.lua"), "a refused delete removed the file")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision, "a refused delete advanced the floor")
	assert.NotContains(t, stdout.String(), "pull: applied", "a refused delete reported an apply")
}

func TestPullNonInteractiveRefusesWhenTheReviewCannotBeWritten(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout bytes.Buffer
	code := 0
	command := newPullTestCommand(
		t, fixture, &stdout, failingWriter{}, &code, pullTestSession(), nil, reader, nil,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stdout.String())

	require.NoFileExists(t, fixture.targetPath("init.lua"), "an unwritable review applied a file")
	loaded, err := config.Load(fixture.paths)
	require.NoError(t, err)
	assert.Empty(t, loaded.Targets, "an unwritable review adopted a target")
	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings, "an unwritable review left a local binding")
}

func TestPullNonInteractiveRefusesAConfigurationThatChangedDuringTheReview(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	mutating := &pullMutatingWriter{target: &stderr, mutate: func() {
		path := filepath.Join(fixture.paths.AppConfigDir(), config.FileName)
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, append(content, []byte("\n# reviewed elsewhere\n")...), 0o600))
	}}
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, mutating, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	staleConfiguration := "the local configuration changed after the review was written"
	assert.Contains(t, lastErrorMessage(stderr.String()), staleConfiguration)
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a refused run wrote the published content")
}

func TestPullNonInteractiveFalseReviewsTheProposal(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(
		command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive=false",
	)
	require.Equal(t, 0, code, stderr.String())

	assert.Empty(t, stderr.String(), "a reviewed run wrote to stderr")
	assert.Contains(t, stdout.String(), "confirmation: ", "the reviewed run printed no token")
	assert.Contains(t, stdout.String(), "plan only; nothing was applied", "the reviewed run applied the plan")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a reviewed run wrote the published content")
}

func TestPullNonInteractiveAcceptsAStrandedFloor(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.unselectedTargetView(t, "synthetic unselected position")
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Contains(t, stderr.String(), "can be adopted without writing files", "the acceptance review")
	assert.NotContains(t, stdout.String()+stderr.String(), "confirmation:", "a token was printed")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision+1, accepted.Revision, "the accepted revision")
	assert.Equal(t, before.Sequence+1, accepted.Sequence, "the accepted sequence")
	assert.Contains(t, stdout.String(), "floor: revision=", "the accepted floor report")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "an acceptance-only run wrote a file")
}

func TestPullNonInteractiveRefusesAnAcceptanceWhoseLocalFilesMoved(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.unselectedTargetView(t, "synthetic unselected position")
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	mutating := &pullMutatingWriter{target: &stderr, mutate: func() {
		require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), []byte("local edit"), 0o600))
	}}
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, mutating, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	assert.Contains(t, lastErrorMessage(stderr.String()), "pull refused: ", "the acceptance fence")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision, "a refused acceptance advanced the floor")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, "local edit", string(content), "a refused acceptance overwrote the local edit")
}

func TestPullNonInteractiveReportsAMatchingPositionWithoutAReview(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Empty(t, stderr.String(), "a matching position produced a review")
	assert.Contains(t, stdout.String(), "pull: matches\n", "the finding")
	assert.NotContains(t, stdout.String(), "pull: applied", "a matching position reported an apply")
}

func TestPullNonInteractiveRefusesAnApplyLeaseWithoutReplayingTheReview(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}

	journal, err := publicationstate.OpenJournal(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	lease, err := journal.AcquireApplyLease(context.Background())
	require.NoError(t, err)
	require.NoError(t, journal.Close())
	defer func() { assert.NoError(t, lease.Close()) }()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	assert.Contains(t, stderr.String(), "apply_lease_held", "the lease refusal")
	assert.NotContains(t, stdout.String(), "apply: ", "the review was replayed to stdout")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a refused apply wrote the published content")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision, "a refused apply advanced the floor")
}

func TestPullFileSetTargetMismatchComparesThePublishedDescriptor(t *testing.T) {
	portable := model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
	tests := []struct {
		name      string
		published []model.Target
		reason    string
		mismatch  bool
	}{
		{
			name:      "the position names the target at the same root",
			published: []model.Target{portable},
		},
		{
			name:      "the position names no such target",
			published: []model.Target{{ID: "other", Source: model.SourceFiles, Root: portable.Root}},
			reason:    "the published position names no files target files",
			mismatch:  true,
		},
		{
			name: "the position publishes a different root",
			published: []model.Target{{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "config-moved", Kind: model.SelectionDirectory},
			}},
			reason:   "the published target files is files:home/config-moved and this machine configures it at files:home/config",
			mismatch: true,
		},
		{
			name: "a legacy position without a root cannot be compared",
			published: []model.Target{{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			material := pullApplyMaterial{Targets: test.published}
			reason, mismatched := pullFileSetTargetMismatch(material, portable)
			assert.Equal(t, test.mismatch, mismatched, "mismatch")
			assert.Equal(t, test.reason, reason, "reason")
		})
	}
}

func TestPullPlanDeletesNamesEveryDelete(t *testing.T) {
	plan := service.PublicationApplyPlan{Entries: []service.PublicationApplyPlanEntry{
		{TargetID: "files", Path: "a.ini", Operation: service.PublicationApplyWrite},
		{TargetID: "files", Path: "b.ini", Operation: service.PublicationApplyDelete},
		{TargetID: "files", Path: "c.ini", Operation: service.PublicationApplyDelete},
		{TargetID: "files", Path: "d.ini", Operation: service.PublicationApplyUnchanged},
	}}
	deletes := pullPlanDeletes(plan)
	require.Len(t, deletes, 2, "delete count")
	assert.Equal(t, "b.ini", deletes[0].Path, "first delete")
	assert.Equal(t, "c.ini", deletes[1].Path, "second delete")
	assert.Empty(t, pullPlanDeletes(service.PublicationApplyPlan{}), "an empty plan carries a delete")
}

func TestPullNonInteractiveHoldsTheConfigurationGuard(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	configuration := service.FileConfigPort{Paths: fixture.paths}
	snapshot, err := configuration.Snapshot(context.Background())
	require.NoError(t, err)

	guard, err := pullHoldConfigurationGuard(context.Background(), fixture.paths, snapshot.Token)
	require.NoError(t, err)
	defer guard.Release()

	done := make(chan error, 1)
	go func() {
		_, updateErr := configuration.Update(
			context.Background(),
			snapshot.Token,
			func(current config.Config) (config.Config, error) { return current, nil },
		)
		done <- updateErr
	}()
	select {
	case writeErr := <-done:
		assert.Fail(t, "a configuration write landed while the guard was held", "err=%v", writeErr)
	case <-time.After(200 * time.Millisecond):
	}

	guard.Release()
	select {
	case writeErr := <-done:
		require.NoError(t, writeErr, "the configuration write after the guard released")
	case <-time.After(10 * time.Second):
		assert.Fail(t, "the configuration write never completed after the guard released")
	}
}

func TestPullNonInteractiveRefusesAGuardBoundToAnotherConfiguration(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	configuration := service.FileConfigPort{Paths: fixture.paths}
	snapshot, err := configuration.Snapshot(context.Background())
	require.NoError(t, err)
	_, err = configuration.Update(
		context.Background(),
		snapshot.Token,
		func(current config.Config) (config.Config, error) { return current, nil },
	)
	require.NoError(t, err)

	guard, err := pullHoldConfigurationGuard(context.Background(), fixture.paths, snapshot.Token)
	require.Error(t, err, "a moved configuration token acquired the guard")
	assert.Nil(t, guard, "a refused guard was returned")
	assert.Contains(t, err.Error(), "the local configuration changed after the review was written")
}

func runManualCommandForTest(command *urfave.Command, exitCode *int, args ...string) int {
	ctx := context.Background()
	arguments := append([]string{"dottie"}, args...)
	if err := command.Run(ctx, arguments); err != nil && *exitCode == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return *exitCode
}

func TestManualStatusRefusalUsesDistinctExitCodeAndEscapesControls(t *testing.T) {
	factory := func() (*service.Coordinator, func(), error) {
		return nil, func() {}, errors.New("unsafe\nrefusal")
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newManualCommand(&stdout, &stderr, &code, factory)
	code = runManualCommandForTest(command, &code, "status")
	require.Equal(t, 3, code)
	assert.Empty(t, stdout.String())
	assert.NotContains(t, stderr.String(), "unsafe\nrefusal")
	assert.Contains(t, stderr.String(), "unsafe\\x0Arefusal")
}

func TestManualStatusReportsSelectedTargetsWithoutJournalRows(t *testing.T) {
	root := t.TempDir()
	paths := platform.Paths{Home: root + "/home", StateHome: root + "/state", CacheHome: root + "/cache"}
	store, err := state.Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	configuration := config.Default()
	configuration.Targets = []config.Target{
		{
			ID:     "prefs",
			Source: model.SourceFiles,
			Mode:   config.Review,
			Root:   &config.Root{Base: model.RootHome, Path: "prefs", Kind: model.SelectionDirectory},
		},
	}
	factory := func() (*service.Coordinator, func(), error) {
		coordinator, err := service.NewCoordinator(
			service.Dependencies{Config: statusTestConfig{value: configuration}, State: store},
		)
		return coordinator, func() {}, err
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newManualCommand(&stdout, &stderr, &code, factory)
	code = runManualCommandForTest(command, &code, "status")
	require.Equal(t, 0, code)
	assert.Empty(t, stderr.String())
	assert.Contains(t, stdout.String(), "prefs\tfiles\treview\tunknown\titems=0")
}

func newManualStatusTestStore(t *testing.T) (*state.Store, platform.Paths) {
	t.Helper()
	root := t.TempDir()
	paths := platform.Paths{Home: root + "/home", StateHome: root + "/state", CacheHome: root + "/cache"}
	store, err := state.Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	return store, paths
}

func TestManualStatusPrintsRecordedVaultSelection(t *testing.T) {
	store, paths := newManualStatusTestStore(t)
	selection := state.VaultSelection{Vault: [32]byte{0x09, 0x11, 0x23}, DeviceID: "synthetic-device", RecordedAt: 7}
	require.NoError(t, store.PutVaultSelection(context.Background(), selection))
	configuration := config.Default()
	factory := func() (*service.Coordinator, func(), error) {
		coordinator, err := service.NewCoordinator(
			service.Dependencies{Config: statusTestConfig{value: configuration}, State: store},
		)
		return coordinator, func() {}, err
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newManualCommand(&stdout, &stderr, &code, factory)
	code = runManualCommandForTest(command, &code, "status")
	require.Equal(t, 0, code, "exit code")
	assert.Empty(t, stderr.String(), "stderr")
	assert.Equal(
		t,
		"vault\t"+hex.EncodeToString(selection.Vault[:])+"\tdevice=synthetic-device\nno targets selected\n",
		stdout.String(),
		"stdout",
	)
	_, statErr := os.Lstat(paths.PublicationStateDir())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "status opened the publication position store")
}

func TestManualStatusPrintsAbsentVaultSelection(t *testing.T) {
	store, _ := newManualStatusTestStore(t)
	factory := func() (*service.Coordinator, func(), error) {
		coordinator, err := service.NewCoordinator(
			service.Dependencies{Config: statusTestConfig{value: config.Default()}, State: store},
		)
		return coordinator, func() {}, err
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newManualCommand(&stdout, &stderr, &code, factory)
	code = runManualCommandForTest(command, &code, "status")
	require.Equal(t, 0, code, "exit code")
	assert.Empty(t, stderr.String(), "stderr")
	assert.Equal(t, "no vault selection recorded\nno targets selected\n", stdout.String(), "stdout")
}

func TestManualStatusPrintsTheAdoptedPublicationBindingVault(t *testing.T) {
	store, paths := newManualStatusTestStore(t)
	binding := publicationstate.Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x5a},
	}
	binding.Repository = "at://" + binding.AccountDID
	require.NoError(t, os.MkdirAll(paths.PublicationStateDir(), 0o700))
	require.NoError(t, os.Chmod(paths.PublicationStateDir(), 0o700))
	position, err := publicationstate.Open(paths.PublicationStateDir(), binding)
	require.NoError(t, err)
	require.NoError(t, position.Close())
	factory := func() (*service.Coordinator, func(), error) {
		coordinator, err := service.NewCoordinator(
			service.Dependencies{Config: statusTestConfig{value: config.Default()}, State: store, Paths: paths},
		)
		return coordinator, func() {}, err
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newManualCommand(&stdout, &stderr, &code, factory)
	code = runManualCommandForTest(command, &code, "status")
	require.Equal(t, 0, code, "exit code")
	assert.Empty(t, stderr.String(), "stderr")
	assert.Equal(
		t,
		"no vault selection recorded\nvault-adopted\t"+hex.EncodeToString(
			binding.Vault[:],
		)+"\tfrom=publication-binding\tmode=public\tlayout=root\nno targets selected\n",
		stdout.String(),
		"stdout",
	)
	assert.NotContains(t, stdout.String(), binding.AccountDID, "stdout contains the account DID")
}

func TestManualStatusKeepsRecordedAndAdoptedVaultsDistinct(t *testing.T) {
	recorded := service.VaultSelection{Vault: [32]byte{0x5b}, DeviceID: "synthetic-device"}
	recordedLine := "vault\t" + hex.EncodeToString(recorded.Vault[:]) + "\tdevice=synthetic-device\n"
	adopted := [32]byte{0x5c}
	adoptedLine := "vault-adopted\t" + hex.EncodeToString(adopted[:]) + "\tfrom=publication-binding\n"
	tests := []struct {
		name   string
		status service.Status
		want   string
	}{
		{
			name:   "recorded only",
			status: service.Status{Vaults: []service.VaultSelection{recorded}},
			want:   recordedLine + "no targets selected\n",
		},
		{
			name:   "recorded and adopted agree",
			status: service.Status{Vaults: []service.VaultSelection{recorded}, AdoptedVault: recorded.Vault},
			want:   recordedLine + "no targets selected\n",
		},
		{
			name:   "recorded and adopted differ",
			status: service.Status{Vaults: []service.VaultSelection{recorded}, AdoptedVault: adopted},
			want:   recordedLine + adoptedLine + "no targets selected\n",
		},
		{
			name:   "adopted only",
			status: service.Status{AdoptedVault: adopted},
			want:   "no vault selection recorded\n" + adoptedLine + "no targets selected\n",
		},
		{
			name:   "neither",
			status: service.Status{},
			want:   "no vault selection recorded\nno targets selected\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, renderManualStatus(test.status), "rendered status")
		})
	}
}

func TestStatusDispatchPassesNoSessionFactory(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "pull_adopt.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	closures := make([]string, 0)
	cases := 0
	for _, declaration := range parsed.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Name.Name != "Run" || function.Body == nil {
			continue
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			clause, ok := node.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, expression := range clause.List {
				literal, ok := expression.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING || literal.Value != `"status"` {
					continue
				}
				cases++
				for _, statement := range clause.Body {
					ast.Inspect(statement, func(inner ast.Node) bool {
						if _, closure := inner.(*ast.FuncLit); closure {
							closures = append(closures, "status dispatch passes a factory closure")
						}
						return true
					})
				}
			}
			return true
		})
	}
	assert.Equal(t, 1, cases, "status dispatch case")
	assert.Empty(t, closures, "status must be wired without a keyring or session factory")
}

type statusTestConfig struct {
	value config.Config
}

func (port statusTestConfig) Load(context.Context) (config.Config, error) { return port.value, nil }

func (statusTestConfig) Snapshot(context.Context) (config.Snapshot, error) {
	return config.Snapshot{}, errors.New("unexpected config snapshot")
}

func (statusTestConfig) Update(
	context.Context,
	config.Token,
	func(config.Config) (config.Config, error),
) (config.Snapshot, error) {
	return config.Snapshot{}, errors.New("unexpected config update")
}

func TestManualStatusListsAliasModeAndLayoutForARecordedVault(t *testing.T) {
	store, paths := newManualStatusTestStore(t)
	binding := publicationstate.Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x09, 0x11, 0x23},
	}
	binding.Repository = "at://" + binding.AccountDID
	require.NoError(t, os.MkdirAll(paths.PublicationStateDir(), 0o700))
	require.NoError(t, os.Chmod(paths.PublicationStateDir(), 0o700))
	position, err := publicationstate.Open(paths.PublicationStateDir(), binding)
	require.NoError(t, err)
	require.NoError(t, position.Close())
	require.NoError(t, store.PutVaultSelection(context.Background(), state.VaultSelection{
		Vault: binding.Vault, DeviceID: "synthetic-device", RecordedAt: 7,
		Alias: "main", AccountDID: binding.AccountDID,
	}))
	factory := func() (*service.Coordinator, func(), error) {
		coordinator, err := service.NewCoordinator(
			service.Dependencies{Config: statusTestConfig{value: config.Default()}, State: store, Paths: paths},
		)
		return coordinator, func() {}, err
	}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newManualCommand(&stdout, &stderr, &code, factory)
	code = runManualCommandForTest(command, &code, "status")
	require.Equal(t, 0, code, "exit code")
	assert.Empty(t, stderr.String(), "stderr")
	assert.Equal(
		t,
		"vault\t"+hex.EncodeToString(binding.Vault[:])+
			"\tdevice=synthetic-device\talias=main\tmode=public\tlayout=root\nno targets selected\n",
		stdout.String(),
		"stdout",
	)
}

func TestManualStatusListsAccountsWhenSeveralAreRecorded(t *testing.T) {
	first := service.VaultSelection{
		Vault: [32]byte{0x5d}, DeviceID: "device-a", AccountDID: "did:plc:one",
	}
	second := service.VaultSelection{
		Vault: [32]byte{0x5e}, DeviceID: "device-b", AccountDID: "did:plc:two",
	}
	output := renderManualStatus(service.Status{Vaults: []service.VaultSelection{first, second}})
	assert.Contains(t, output, "vault\t"+hex.EncodeToString(first.Vault[:])+"\tdevice=device-a\taccount=did:plc:one")
	assert.Contains(t, output, "vault\t"+hex.EncodeToString(second.Vault[:])+"\tdevice=device-b\taccount=did:plc:two")
}

func publicationProposalStoreDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	return directory
}

func publicationProposalSummaries(t *testing.T, segments, entries, pathBytes int) []byte {
	t.Helper()
	summaries := make([]publicationstate.SegmentSummary, 0, segments)
	for segment := range segments {
		references := make([]publicationstate.PayloadEntryReference, 0, entries)
		for index := range entries {
			references = append(references, publicationstate.PayloadEntryReference{
				Path: fmt.Sprintf("%s%03d", strings.Repeat("f", pathBytes), index),
				CID:  []byte{0x01, 0x55, 0x12, byte(index >> 8), byte(index)},
				Size: uint64(index + 1),
			})
		}
		summaries = append(summaries, publicationstate.SegmentSummary{
			TargetID: fmt.Sprintf("target-%03d", segment),
			Form:     publicationstate.PayloadFormFileSet,
			Entries:  references,
		})
	}
	encoded, err := publicationstate.EncodeSegmentSummaries(summaries)
	require.NoError(t, err)
	return encoded
}

func publicationProposalRecordFor(
	segments []byte,
	form publication.PayloadForm,
	publicationID [16]byte,
) service.PublicationProposalRecord {
	return service.PublicationProposalRecord{
		Version: 3,
		Binding: publicationstate.Binding{
			AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
			Backend:    publicationstate.BackendPublicRepo,
			Repository: "at://did:plc:abcdefghijklmnopqrstuvwx",
			Vault:      [32]byte{0x62},
		},
		DatabaseID: [32]byte{0x64}, Generation: 1, FloorRevision: 0,
		CandidateRecordCID: []byte{0x66},
		Form:               form,
		Segments:           segments,
		PayloadsDigest:     [32]byte{0x67},
		Review: publicationstate.LocalReviewContext{
			SelectionDigest: [32]byte{0x68}, SelectionRevision: 1,
			ApprovalDigest: [32]byte{0x69}, ApprovalRevision: 1,
		},
		PublicationID: publicationID,
		Lifecycle:     publicationstate.AttemptPrepared,
		Confirmation:  [32]byte{0x6a},
	}
}

func TestPublicationProposalAcceptsASummarySetAboveTheFormerFileBound(t *testing.T) {
	store := newPublicationProposalStore(publicationProposalStoreDirectory(t))
	segments := publicationProposalSummaries(t, 1, 64, 1000)
	require.Greater(t, len(segments), 8<<10, "the fixture does not exceed the former bound")
	require.Less(t, len(segments), publicationProposalFileLimit)
	record := publicationProposalRecordFor(segments, publication.PayloadFormFileSet, [16]byte{0x71, 0x01})
	require.NoError(t, store.Issue(context.Background(), record))

	listed, err := store.List(context.Background())
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, record.Segments, listed[0].Segments)
	assert.Equal(t, record.PublicationID, listed[0].PublicationID)
	assert.Equal(t, record.Form, listed[0].Form)
}

func TestPublicationProposalRefusesAnOversizedRecordWithoutWriting(t *testing.T) {
	directory := publicationProposalStoreDirectory(t)
	store := newPublicationProposalStore(directory)
	segments := publicationProposalSummaries(t, 40, 64, 1000)
	require.Greater(t, len(segments), publicationProposalFileLimit)
	record := publicationProposalRecordFor(segments, publication.PayloadFormMixed, [16]byte{0x71, 0x02})

	err := store.Issue(context.Background(), record)
	require.Error(t, err)
	require.ErrorIs(t, err, errProposalRecordTooLarge)

	entries, readErr := os.ReadDir(directory)
	require.NoError(t, readErr)
	assert.Empty(t, entries, "an oversized proposal was written")

	listed, listErr := store.List(context.Background())
	require.NoError(t, listErr)
	assert.Empty(t, listed, "an oversized proposal poisoned the listing")
}

func TestPublicationProposalRefusesAFileAboveTheBoundOnRead(t *testing.T) {
	directory := publicationProposalStoreDirectory(t)
	store := newPublicationProposalStore(directory)
	record := publicationProposalRecordFor(
		cliEncodedPackedSegments(t),
		publication.PayloadFormPacked,
		[16]byte{0x71, 0x03},
	)
	encoded, err := encodeProposalRecord(record)
	require.NoError(t, err)
	oversized := append(append([]byte(nil), encoded...), bytes.Repeat([]byte(" "), publicationProposalFileLimit)...)
	require.NoError(t, os.WriteFile(store.path(record.PublicationID), oversized, 0o600))

	_, err = store.List(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, errProposalRecordInvalid)
}

func TestPublicationProposalReadsALegacyHexSegmentsField(t *testing.T) {
	directory := publicationProposalStoreDirectory(t)
	store := newPublicationProposalStore(directory)
	segments := publicationProposalSummaries(t, 1, 4, 8)
	record := publicationProposalRecordFor(segments, publication.PayloadFormFileSet, [16]byte{0x71, 0x04})

	encoded, err := encodeProposalRecord(record)
	require.NoError(t, err)
	legacy := bytes.Replace(
		encoded,
		[]byte(`"segments":"`+base64.StdEncoding.EncodeToString(segments)+`"`),
		[]byte(`"segments":"`+hex.EncodeToString(segments)+`"`),
		1,
	)
	require.NotEqual(t, encoded, legacy, "the fixture did not rewrite the segments field")
	require.NoError(t, os.WriteFile(store.path(record.PublicationID), legacy, 0o600))

	listed, err := store.List(context.Background())
	require.NoError(t, err, "a legacy hex proposal was rejected")
	require.Len(t, listed, 1)
	assert.Equal(t, segments, listed[0].Segments)
}

func TestPublicationProposalRefusesAnArraySegmentsField(t *testing.T) {
	directory := publicationProposalStoreDirectory(t)
	store := newPublicationProposalStore(directory)
	record := publicationProposalRecordFor(
		cliEncodedPackedSegments(t),
		publication.PayloadFormPacked,
		[16]byte{0x71, 0x05},
	)
	encoded, err := encodeProposalRecord(record)
	require.NoError(t, err)
	segments, err := decodeProposalSegments(
		string(cliEncodedPackedSegments(t)),
	)
	require.Error(t, err)
	assert.Nil(t, segments)

	array := bytes.Replace(encoded, []byte(`"segments":"`), []byte(`"segments":[`), 1)
	require.NoError(t, os.WriteFile(store.path(record.PublicationID), array, 0o600))
	_, listErr := store.List(context.Background())
	require.Error(t, listErr)
}

func TestPublicationProposalConsumeKeepsTheFileReadable(t *testing.T) {
	directory := publicationProposalStoreDirectory(t)
	store := newPublicationProposalStore(directory)
	segments := publicationProposalSummaries(t, 1, 64, 32)
	record := publicationProposalRecordFor(segments, publication.PayloadFormFileSet, [16]byte{0x71, 0x06})
	require.NoError(t, store.Issue(context.Background(), record))
	require.NoError(t, store.Consume(context.Background(), record.PublicationID))

	listed, err := store.List(context.Background())
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.True(t, listed[0].Consumed)
	assert.Equal(t, segments, listed[0].Segments)

	info, err := os.Stat(store.path(record.PublicationID))
	require.NoError(t, err)
	assert.LessOrEqual(t, info.Size(), int64(publicationProposalFileLimit))
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestPublicationProposalStoreRoundTripsTheBoundDropSet(t *testing.T) {
	fixture := newPublicationPushTestFixture(t)
	var publicationID [16]byte
	_, err := rand.Read(publicationID[:])
	require.NoError(t, err)
	record := service.PublicationProposalRecord{
		Version:            3,
		Binding:            fixture.binding,
		DatabaseID:         [32]byte{0x65},
		Generation:         1,
		FloorRevision:      1,
		CandidateRecordCID: []byte{0x66},
		Form:               publication.PayloadFormPacked,
		Segments:           cliEncodedPackedSegments(t),
		Drop:               []string{"retired"},
		PayloadsDigest:     [32]byte{0x67},
		Review: publicationstate.LocalReviewContext{
			SelectionDigest:   [32]byte{0x68},
			SelectionRevision: 1,
			ApprovalDigest:    [32]byte{0x69},
			ApprovalRevision:  1,
		},
		PublicationID: publicationID,
		Lifecycle:     publicationstate.AttemptPrepared,
		Confirmation:  [32]byte{0x6a},
	}
	ctx := context.Background()
	require.NoError(t, fixture.records.Issue(ctx, record))

	records, err := fixture.records.List(ctx)
	require.NoError(t, err)
	require.Len(t, records, 1)
	assert.Equal(t, []string{"retired"}, records[0].Drop, "the retained proposal lost its drop instruction")
	assert.Equal(t, record.Drop, records[0].Drop)
}

func TestPublicationProposalRoundTripsKeyLayout(t *testing.T) {
	record := publicationProposalRecordFor(
		cliEncodedPackedSegments(t),
		publication.PayloadFormPacked,
		[16]byte{0x71, 0x05},
	)
	record.Binding.KeyLayout = publication.KeyLayoutExtra
	encoded, err := encodeProposalRecord(record)
	require.NoError(t, err)
	assert.Contains(t, string(encoded), `"layout":"extra"`)

	decoded, err := decodeProposalRecord(encoded)
	require.NoError(t, err)
	assert.Equal(t, record.Binding, decoded.Binding)

	store := newPublicationProposalStore(publicationProposalStoreDirectory(t))
	require.NoError(t, store.Issue(context.Background(), record))
	listed, err := store.List(context.Background())
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, record.Binding, listed[0].Binding)

	selected, found, err := selectPublicationProposal(
		listed,
		record.Binding,
		true,
		[32]byte{},
	)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, record.PublicationID, selected.PublicationID)

	original := record.Binding
	original.KeyLayout = publication.KeyLayoutOriginal
	_, found, err = selectPublicationProposal(
		[]service.PublicationProposalRecord{decoded},
		original,
		true,
		[32]byte{},
	)
	require.ErrorIs(t, err, service.ErrPublicationProposalAbsent)
	assert.False(t, found)

	decoded.Binding.KeyLayout = publication.KeyLayoutOriginal
	legacy, err := encodeProposalRecord(decoded)
	require.NoError(t, err)
	assert.NotContains(t, string(legacy), `"layout"`)
	legacyDecoded, err := decodeProposalRecord(legacy)
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutOriginal, legacyDecoded.Binding.KeyLayout)
}

func TestPublicationProposalRejectsAmbiguousLayoutFields(t *testing.T) {
	record := publicationProposalRecordFor(
		cliEncodedPackedSegments(t),
		publication.PayloadFormPacked,
		[16]byte{0x71, 0x06},
	)
	record.Binding.KeyLayout = publication.KeyLayoutExtra
	encoded, err := encodeProposalRecord(record)
	require.NoError(t, err)
	tests := map[string][]byte{
		"null":  []byte(strings.Replace(string(encoded), `"layout":"extra"`, `"layout":null`, 1)),
		"empty": []byte(strings.Replace(string(encoded), `"layout":"extra"`, `"layout":""`, 1)),
		"duplicate": []byte(
			strings.Replace(string(encoded), `"layout":"extra"`, `"layout":"extra","layout":"extra"`, 1),
		),
		"unknown": []byte(strings.Replace(string(encoded), `"layout":"extra"`, `"layout":"future"`, 1)),
	}
	for name, corrupt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := decodeProposalRecord(corrupt)
			require.ErrorIs(t, err, errProposalRecordInvalid)
		})
	}
}

const v1ApplyEngineImport = "github.com/lamb-systems/dottie/internal/syncengine"

var removedV1ApplySymbols = map[string]bool{
	"Apply":                       true,
	"ApplyRequest":                true,
	"ErrNotActionable":            true,
	"ErrPreconditionChanged":      true,
	"ErrRecoveryRequired":         true,
	"MaxRollbackMaterialBytes":    true,
	"ModePolicy":                  true,
	"NotActionableError":          true,
	"PartialApplyError":           true,
	"Postimage":                   true,
	"RollbackApplied":             true,
	"RollbackAppliedWithSettings": true,
	"RollbackMaterialLimitError":  true,
	"RollbackReport":              true,
	"SettingPostimage":            true,
	"UnsupportedApplyEntryError":  true,
}

var removedV1Commands = []string{
	"recover", "export", "import", "prune", "history", "devices", "recoverCommand", "finalize",
}

var removedV1ServiceSymbols = map[string]bool{
	"Enroll":             true,
	"Revoke":             true,
	"RevokeApproval":     true,
	"RecordCheckpoint":   true,
	"FinalizeVaultTrust": true,
	"PrepareArchive":     true,
	"ValidateArchive":    true,
}

func TestRetiredV1CommandsAreGone(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := filepath.Glob(filepath.Join(root, "internal", "cli", "*.go"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	present := make([]string, 0)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		require.NoError(t, parseErr)
		ast.Inspect(parsed, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, unquoteErr := strconv.Unquote(literal.Value)
			if unquoteErr != nil {
				return true
			}
			for _, retired := range removedV1Commands {
				if value == retired {
					present = append(present, filepath.Base(file)+": "+retired)
				}
			}
			return true
		})
	}
	assert.Empty(t, present, "a retired command name is still registered")
}

func TestRetiredV1ServiceSymbolsHaveNoCaller(t *testing.T) {
	root := filepath.Join("..", "..")
	directories := []string{
		filepath.Join(root, "internal", "cli"),
		filepath.Join(root, "internal", "service"),
		filepath.Join(root, "cmd"),
	}

	references := make([]string, 0)
	for _, directory := range directories {
		entries, err := os.ReadDir(directory)
		require.NoError(t, err)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			path := filepath.Join(directory, entry.Name())
			parsed, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			require.NoError(t, parseErr)
			ast.Inspect(parsed, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok || removedV1ServiceSymbols[selector.Sel.Name] {
					if ok {
						references = append(references, entry.Name()+": "+selector.Sel.Name)
					}
				}
				return true
			})
		}
	}
	assert.Empty(t, references, "a retired service entry point still has a production caller")
}

func TestRemovedV1ApplyEngineHasNoProductionReference(t *testing.T) {
	root := filepath.Join("..", "..")

	reintroduced := make([]string, 0)
	syncengineDir := filepath.Join(root, "internal", "syncengine")
	entries, err := os.ReadDir(syncengineDir)
	require.NoError(t, err, "read syncengine directory")
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(syncengineDir, entry.Name())
		found, err := fileDeclaresRemovedApplySymbol(path)
		require.NoError(t, err, "parse syncengine file")
		reintroduced = append(reintroduced, found...)
	}
	assert.Empty(t, reintroduced, "the retired v1 apply engine must stay deleted")

	references := make([]string, 0)
	for _, directory := range []string{"cmd", filepath.Join("internal", "cli"), filepath.Join("internal", "service")} {
		entries, err := os.ReadDir(filepath.Join(root, directory))
		require.NoError(t, err, "read production directory")
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			path := filepath.Join(root, directory, entry.Name())
			found, err := fileReferencesRemovedApplySymbol(path)
			require.NoError(t, err, "parse production file")
			if found {
				references = append(references, path)
			}
		}
	}
	assert.Empty(t, references, "production code must not reach the retired v1 apply engine")
}

func fileDeclaresRemovedApplySymbol(path string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	found := make([]string, 0)
	for _, declaration := range file.Decls {
		switch declaration := declaration.(type) {
		case *ast.FuncDecl:
			if declaration.Recv == nil && removedV1ApplySymbols[declaration.Name.Name] {
				found = append(found, declaration.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range declaration.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					if removedV1ApplySymbols[spec.Name.Name] {
						found = append(found, spec.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						if removedV1ApplySymbols[name.Name] {
							found = append(found, name.Name)
						}
					}
				}
			}
		}
	}
	return found, nil
}

func fileReferencesRemovedApplySymbol(path string) (bool, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return false, err
	}
	local := ""
	for _, imported := range file.Imports {
		value, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			return false, err
		}
		if value != v1ApplyEngineImport {
			continue
		}
		local = "syncengine"
		if imported.Name != nil {
			local = imported.Name.Name
		}
	}
	if local == "" || local == "_" || local == "." {
		return false, nil
	}
	found := false
	ast.Inspect(file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok || !removedV1ApplySymbols[selector.Sel.Name] {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if ok && identifier.Name == local {
			found = true
		}
		return true
	})
	return found, nil
}

func interruptedApplyRow(
	t *testing.T,
	directory string,
	content, disk string,
) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "interrupted")
	require.NoError(t, os.Mkdir(root, 0o700))
	destination := filepath.Join(root, "note.ini")
	require.NoError(t, os.WriteFile(destination, []byte(disk), 0o600))
	info, err := os.Lstat(root)
	require.NoError(t, err)
	anchor, ok := publicationstate.NewJournalAnchor(root, info)
	require.True(t, ok)

	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := publicationstate.Open(directory, publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + pullTestDID,
		Vault:      [32]byte{0x62},
	})
	require.NoError(t, err)
	require.NoError(t, store.Close())
	journal, err := publicationstate.OpenJournal(directory)
	require.NoError(t, err)
	preimage := publicationstate.ObservedJournalFile([]byte("before"))
	preimage.Mode = 0o600
	postimage := publicationstate.ObservedJournalFile([]byte(content))
	postimage.Mode = 0o600
	_, err = journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: [32]byte{0x62}, Operation: "apply",
		DestinationDir: root, DestinationPath: "note.ini",
		Anchor: anchor, Preimage: &preimage, PreimageBytes: []byte("before"), Postimage: postimage,
	})
	require.NoError(t, err)
	require.NoError(t, journal.Close())
	return root
}

func matchingLocalPublication(t *testing.T, fixture *pullTestFixture) {
	t.Helper()
	require.NoError(t, os.WriteFile(
		fixture.targetPath("init.lua"), []byte(pullTestBaseContent), 0o600,
	))
}

func TestPullAcceptanceOnlyRefusesToAdvanceOverAnIndeterminateApply(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	matchingLocalPublication(t, fixture)
	interruptedApplyRow(t, fixture.paths.PublicationStateDir(), "done", "third")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	require.Contains(t, stdout.String(), "acceptance only")
	token := pullTestConfirmation(t, stdout.String())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(
		command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	)
	assert.Equal(t, 4, code, stderr.String())
	assert.Contains(t, stderr.String(), "unresolved")

	inspection, err := publicationstate.Inspect(
		context.Background(), fixture.paths.PublicationStateDir(), fixture.binding,
	)
	require.NoError(t, err)
	assert.False(t, inspection.Present, "the floor advanced over an unresolved apply")
	live, err := publicationstate.LiveJournalRows(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Equal(t, int64(1), live, "the unresolved journal row was retired")
}

func TestPullAcceptanceOnlySettlesAnApplyOutsideTheConfiguredTargets(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	matchingLocalPublication(t, fixture)
	root := interruptedApplyRow(t, fixture.paths.PublicationStateDir(), "done", "done")
	require.NotEqual(
		t, filepath.Join(fixture.paths.Home, "config"), root,
		"the interrupted apply was written inside the configured target",
	)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	require.Contains(t, stdout.String(), "acceptance only")
	token := pullTestConfirmation(t, stdout.String())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(
		command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	)
	require.Equal(t, 0, code, stderr.String())

	inspection, err := publicationstate.Inspect(
		context.Background(), fixture.paths.PublicationStateDir(), fixture.binding,
	)
	require.NoError(t, err)
	assert.True(t, inspection.Present, "the settled apply did not let the floor advance")
	live, err := publicationstate.LiveJournalRows(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Zero(t, live, "the settled apply left a live journal row")
}

func TestPullWithoutAConfiguredTargetAdoptsWithoutTouchingALiveApply(t *testing.T) {
	fixture := newPullTestFixture(t)
	interruptedApplyRow(t, fixture.paths.PublicationStateDir(), "done", "done")
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "adopt: create target files (files:home/config, directory, mode review)")
	assert.Contains(t, stdout.String(), "adoption only; nothing local was read or changed")

	inspection, err := publicationstate.Inspect(
		context.Background(), fixture.paths.PublicationStateDir(), fixture.binding,
	)
	require.NoError(t, err)
	assert.False(t, inspection.Present, "an adoption-only pull advanced the floor")
	live, err := publicationstate.LiveJournalRows(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Equal(t, int64(1), live, "an adoption-only pull discarded a live row")
}

func TestPullWithAnExistingFloorAndNoConfiguredTargetReportsALiveApply(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	token := pullTestConfirmation(t, stdout.String())
	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(
		command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	)
	require.Equal(t, 0, code, stderr.String())

	snapshot, err := service.FileConfigPort{Paths: fixture.paths}.Snapshot(t.Context())
	require.NoError(t, err)
	_, err = service.FileConfigPort{Paths: fixture.paths}.Update(
		t.Context(), snapshot.Token,
		func(current config.Config) (config.Config, error) {
			current.Targets = nil
			return current, nil
		},
	)
	require.NoError(t, err)
	interruptedApplyRow(t, fixture.paths.PublicationStateDir(), "done", "done")

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	assert.Equal(t, 4, code, stderr.String())
	assert.Contains(t, stderr.String(), "interrupted apply")

	live, liveErr := publicationstate.LiveJournalRows(fixture.paths.PublicationStateDir())
	require.NoError(t, liveErr)
	assert.Equal(t, int64(1), live, "the live row was discarded")
}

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
