package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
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
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/state"
)

type cliFileSetFile struct {
	path    string
	mode    uint32
	content []byte
}

type cliFileSetPublication struct {
	block publicationstate.SnapshotBlock
	head  []byte
	view  publicationstate.SuppliedRepositoryView
	floor publicationstate.Floor
}

func newCLIFileSetPublication(t *testing.T, binding publicationstate.Binding) cliFileSetPublication {
	t.Helper()
	files := []cliFileSetFile{
		{path: "init.lua", mode: 0o600, content: []byte("synthetic file-set init")},
		{path: "lua/config/options.lua", mode: 0o644, content: []byte("synthetic file-set options")},
	}
	block, head := cliFileSetBlock(t, binding, 0, nil, files)
	view := publicationstate.SuppliedRepositoryView{
		Origin: binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: publicationstate.SuppliedContext{
			RepositoryRevision: "synthetic-file-set-revision", RepositoryDigest: []byte{0x71},
		},
		Head:      head,
		Snapshots: []publicationstate.SnapshotBlock{block},
	}
	recordCID, err := publication.RecordCID(block.Raw)
	require.NoError(t, err)
	floor := publicationstate.Floor{
		Revision: 1, Generation: 1, Binding: binding, RecordCID: recordCID, SnapshotKey: block.Key,
		Segments: cliRecordSummaries(t, mustCLIFileSetRecord(t, block.Raw)),
	}
	return cliFileSetPublication{block: block, head: head, view: view, floor: floor}
}

func cliFileSetBlock(
	t *testing.T,
	binding publicationstate.Binding,
	sequence uint64,
	parent []byte,
	files []cliFileSetFile,
) (publicationstate.SnapshotBlock, []byte) {
	t.Helper()
	entries := make([]publication.SnapshotEntry, 0, len(files))
	for _, file := range files {
		blobCID, err := publication.RawPayloadCID(file.content)
		require.NoError(t, err)
		entries = append(entries, publication.SnapshotEntry{
			Path: file.path, Mode: file.mode, Size: uint64(len(file.content)),
			Kind: publication.SnapshotEntryKindFile,
			Blob: publication.BlobReference{
				CID: blobCID, Size: uint64(len(file.content)), MIMEType: publication.BlobMIMEType,
			},
		})
	}
	raw, err := publication.EncodeSnapshot(publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: binding.Vault,
		PublicationID: [16]byte{0x62, 0x31}, PublicationSeq: sequence, Parent: parent,
		Segments: []publication.SnapshotSegment{{
			Target: cliFileSetTargets()[0], Form: publication.SegmentFormEntries, Entries: entries,
		}},
	})
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: binding.Vault,
		PublicationSeq: sequence, SnapshotCID: recordCID,
	})
	require.NoError(t, err)
	key, err := publication.SequenceKey(sequence)
	require.NoError(t, err)
	return publicationstate.SnapshotBlock{Key: key, Raw: raw}, head
}

func cliFileSetTargets() []model.Target {
	return []model.Target{{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}}
}

func pullTestFileSetBinding() publicationstate.Binding {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID, Backend: publicationstate.BackendPublicRepo, Vault: [32]byte{0x62},
	}
	binding.Repository = "at://" + binding.AccountDID
	return binding
}

func fileSetTestReader(fileSet cliFileSetPublication) *pullTestReader {
	return &pullTestReader{
		view: fileSet.view,
		entries: map[string][]byte{
			string(mustCLIFileSetCID(fileSet.block.Raw, 0)): []byte("synthetic file-set init"),
			string(mustCLIFileSetCID(fileSet.block.Raw, 1)): []byte("synthetic file-set options"),
		},
	}
}

func fixtureEntryForCLI(t *testing.T, path string, content []byte, mode uint32) publication.SnapshotEntry {
	t.Helper()
	blobCID, err := publication.RawPayloadCID(content)
	require.NoError(t, err)
	return publication.SnapshotEntry{
		Path: path, Mode: mode, Size: uint64(len(content)),
		Kind: publication.SnapshotEntryKindFile,
		Blob: publication.BlobReference{
			CID: blobCID, Size: uint64(len(content)), MIMEType: publication.BlobMIMEType,
		},
	}
}

func mustCLIFileSetRecord(t *testing.T, raw []byte) publication.SnapshotRecord {
	t.Helper()
	record, err := publication.DecodeSnapshot(raw)
	require.NoError(t, err)
	return record
}

func mustCLIFileSetCID(raw []byte, index int) []byte {
	record, err := publication.DecodeSnapshot(raw)
	if err != nil {
		panic(err)
	}
	return cliRecordFileSetEntries(record)[index].Blob.CID
}

func TestPullApplySnapshotsResolvesAFileSetProviderPayload(t *testing.T) {
	binding := pullTestFileSetBinding()
	fileSet := newCLIFileSetPublication(t, binding)
	reader := fileSetTestReader(fileSet)

	material, err := pullApplySnapshots(context.Background(), pullRemote{
		Reader: reader, Entry: reader.ReadEntry,
	}, fileSet.view, fileSet.floor, false)
	require.NoError(t, err)
	assert.Equal(t, []string{"files"}, material.FileSetTargets)
	require.Len(t, material.Entries, 2)
	assert.Equal(t, "init.lua", material.Entries[0].Path)
	assert.Equal(t, []byte("synthetic file-set init"), material.Entries[0].Content)
	for _, payload := range material.Payloads {
		assert.Empty(t, payload, "a file-set publication carried a packed payload")
	}
}

func TestPullPositionComparisonAcceptsAFileSetFloor(t *testing.T) {
	binding := pullTestFileSetBinding()
	fileSet := newCLIFileSetPublication(t, binding)
	floor := fileSet.floor
	record, err := publication.DecodeSnapshot(fileSet.block.Raw)
	require.NoError(t, err)
	floor.Segments = cliRecordSummaries(t, record)
	assert.Equal(t, pullFinding{Kind: pullFindingMatches}, comparePullPosition(floor, fileSet.view))
	require.NoError(t, syncViewMatchesFloor(floor, fileSet.view))
}

func TestPullAppliesANestedFileSetOntoAFreshTarget(t *testing.T) {
	pullFileSetUmask(t)
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)
	record, err := publication.DecodeSnapshot(fileSet.block.Raw)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, record.PayloadForm())
	require.Len(t, cliRecordFileSetEntries(record), 2)
	require.Len(
		t,
		reader.entries,
		len(cliRecordFileSetEntries(record)),
		"the reader fixture did not supply every file-set entry",
	)
	for _, entry := range cliRecordFileSetEntries(record) {
		require.Contains(t, reader.entries, string(entry.Blob.CID), entry.Path)
	}

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: first-use\n")
	assert.Contains(t, stdout, "apply: changes=4 unchanged=0\n")
	assert.Contains(t, stdout, "apply: mkdir lua\n")
	assert.Contains(t, stdout, "apply: mkdir lua/config\n")
	assert.Contains(
		t,
		stdout,
		fmt.Sprintf("apply: write init.lua size=%d\n", len("synthetic file-set init")),
	)
	assert.Contains(
		t,
		stdout,
		fmt.Sprintf("apply: write lua/config/options.lua size=%d\n", len("synthetic file-set options")),
	)
	assert.Contains(t, stdout, "pull: plan only; nothing was applied; repeat with --confirm ")
	assert.NotContains(t, stdout, "pull: applied")
	token := pullTestConfirmation(t, stdout)
	require.NoDirExists(t, fixture.targetPath("lua"))
	require.NoFileExists(t, fixture.targetPath("init.lua"))
	assert.False(t, pullFileSetFloorPresent(t, fixture), "the unconfirmed plan accepted a floor")

	fixture.configureRoot(t, "", "config-moved")
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did",
		pullTestDID,
		"--vault",
		pullTestVaultHex(),
		"--confirm",
		token,
	)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr, "stale or bound to a different vault")
	assert.NotContains(t, stdout, "pull: applied")
	require.NoDirExists(t, filepath.Join(fixture.paths.Home, "config-moved", "lua"))
	require.NoFileExists(t, fixture.targetPath("init.lua"))
	assert.False(t, pullFileSetFloorPresent(t, fixture), "a stale target root accepted a floor")
	fixture.configureRoot(t, "", "config")

	pullFileSetConfigureRevision(t, fixture, 2)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did",
		pullTestDID,
		"--vault",
		pullTestVaultHex(),
		"--confirm",
		token,
	)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr, "stale or bound to a different vault")
	assert.NotContains(t, stdout, "pull: applied")
	require.NoDirExists(t, fixture.targetPath("lua"))
	require.NoFileExists(t, fixture.targetPath("init.lua"))
	assert.False(t, pullFileSetFloorPresent(t, fixture), "a changed configuration revision accepted a floor")
	fixture.configureRoot(t, "", "config")

	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did",
		pullTestDID,
		"--vault",
		pullTestVaultHex(),
		"--confirm",
		token,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(
		t,
		stdout,
		fmt.Sprintf(
			"pull: applied changes=4 unchanged=0 bytes=%d\n",
			len("synthetic file-set init")+len("synthetic file-set options"),
		),
	)
	assert.Contains(t, stdout, "floor: revision=1 generation=1 sequence=0\n")

	for path, want := range map[string]struct {
		content string
		mode    os.FileMode
	}{
		"init.lua":               {content: "synthetic file-set init", mode: 0o600},
		"lua/config/options.lua": {content: "synthetic file-set options", mode: 0o644},
	} {
		content, err := os.ReadFile(fixture.targetPath(path))
		require.NoError(t, err)
		assert.Equal(t, want.content, string(content), path)
		info, err := os.Lstat(fixture.targetPath(path))
		require.NoError(t, err)
		assert.Equal(t, want.mode, info.Mode().Perm(), path)
	}
	for _, path := range []string{"lua", "lua/config"} {
		info, err := os.Lstat(fixture.targetPath(path))
		require.NoError(t, err)
		assert.True(t, info.IsDir(), path)
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), path)
	}
	assert.Equal(t, int64(2), pullFileSetJournalRows(t, fixture), "a synthesized directory was journaled")
	accepted := fixture.acceptedFloor(t)
	acceptedFileSet := cliFloorFileSet(accepted)
	require.NotEmpty(t, acceptedFileSet, "the accepted floor did not record the file-set payload")
	assert.Empty(t, cliFloorPackedBlob(accepted).CID)
	assert.Zero(t, cliFloorPackedBlob(accepted).Size)
	require.Len(t, acceptedFileSet, len(cliRecordFileSetEntries(record)))
	for index, entry := range cliRecordFileSetEntries(record) {
		assert.Equal(t, entry.Path, acceptedFileSet[index].Path)
		assert.Equal(t, entry.Size, acceptedFileSet[index].Size)
		assert.Equal(t, entry.Blob.CID, acceptedFileSet[index].CID)
	}
	store := fixture.openStore(t)
	material, err := store.ReadAcceptedMaterial(context.Background(), fixture.binding, accepted)
	require.NoError(t, err)
	require.Len(t, cliAcceptedEntries(material), len(cliRecordFileSetEntries(record)))
	for index, entry := range cliAcceptedEntries(material) {
		assert.Equal(t, cliRecordFileSetEntries(record)[index].Path, entry.Path)
		assert.Equal(t, cliRecordFileSetEntries(record)[index].Mode, entry.Mode)
		assert.Equal(t, reader.entries[string(cliRecordFileSetEntries(record)[index].Blob.CID)], entry.Content)
	}
	assert.Empty(t, cliAcceptedPayload(material), "a file-set floor retained a packed payload")
	require.NoError(t, store.Close())

	before := pullTestDirectoryState(t, fixture.paths.Home)
	code, stdout, stderr = runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "pull: matches\n", stdout)
	assert.Equal(t, before, pullTestDirectoryState(t, fixture.paths.Home), "a matching re-pull wrote a local file")
	assert.Equal(t, int64(2), pullFileSetJournalRows(t, fixture), "a matching re-pull journaled an apply")
	assert.Equal(t, uint64(1), fixture.acceptedFloor(t).Revision)
}

func runPullFileSetStep(
	t *testing.T,
	fixture *pullTestFixture,
	reader *pullTestReader,
	args ...string,
) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, args...)
	return code, stdout.String(), stderr.String()
}

func pullFileSetFloorPresent(t *testing.T, fixture *pullTestFixture) bool {
	t.Helper()
	directory, err := publicationstate.ProvisionalDirectory(
		fixture.paths.PublicationPendingDir(),
		fixture.binding,
	)
	require.NoError(t, err)
	inspection, err := publicationstate.Inspect(context.Background(), directory, fixture.binding)
	if err != nil {
		if publicationPositionAbsent(err) {
			return false
		}
		require.NoError(t, err)
	}
	return inspection.Present
}

func pullFileSetConfigureRevision(t *testing.T, fixture *pullTestFixture, revision uint64) {
	t.Helper()
	path := filepath.Join(fixture.paths.AppConfigDir(), config.FileName)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	header := fmt.Sprintf("selection_revision = %d\napproval_revision = %d\n", revision, revision)
	require.NoError(t, os.WriteFile(path, append([]byte(header), content...), 0o600))
}

func pullFileSetJournalRows(t *testing.T, fixture *pullTestFixture) int64 {
	t.Helper()
	journal, err := publicationstate.OpenJournal(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, journal.Close()) }()
	count, err := journal.EntryCount(context.Background())
	require.NoError(t, err)
	return count
}

func pullFileSetUmask(t *testing.T) {
	t.Helper()
	previous := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(previous) })
}

func TestSyncAcceptedSnapshotProjectsAFileSetWithTheSoleTarget(t *testing.T) {
	binding := pullTestFileSetBinding()
	fileSet := newCLIFileSetPublication(t, binding)
	record, err := publication.DecodeSnapshot(fileSet.block.Raw)
	require.NoError(t, err)
	segment := cliAcceptedSegment(t, record.Segments[0].Target.ID)
	for _, entry := range cliRecordFileSetEntries(record) {
		segment.Entries = append(segment.Entries, publicationstate.AcceptedMaterialEntry{
			Path: entry.Path, Mode: entry.Mode, Content: []byte("synthetic file-set " + entry.Path),
		})
	}
	accepted := publicationstate.AcceptedMaterial{
		Floor: fileSet.floor, SnapshotRecord: fileSet.block.Raw,
		Segments: []publicationstate.AcceptedMaterialSegment{segment},
	}
	snapshot, err := syncAcceptedSnapshot(accepted)
	require.NoError(t, err)
	require.Len(t, snapshot.Entries, 4)
	byPath := map[string]model.FileEntry{}
	for _, entry := range snapshot.Entries {
		byPath[entry.File.Path] = *entry.File
	}
	assert.Equal(t, model.FileDirectory, byPath["lua"].Kind)
	assert.Equal(t, model.FileDirectory, byPath["lua/config"].Kind)
	assert.Equal(t, []byte("synthetic file-set lua/config/options.lua"), byPath["lua/config/options.lua"].Content)
}

func TestPullRefusesAFileSetWithoutASoleFilesTarget(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, "other"), 0o700))
	configPath := filepath.Join(fixture.paths.AppConfigDir(), config.FileName)
	file, err := os.OpenFile(configPath, os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = file.WriteString(
		"\n[[targets]]\nid = \"other\"\nsource = \"files\"\n\n[targets.root]\nbase = \"home\"\npath = \"other\"\nkind = \"directory\"\n",
	)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)

	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code, stderr.String())
	assert.Contains(t, stderr.String(), "file-set publication requires the sole local files target")
	assert.NotContains(t, stdout.String(), "confirmation:")

	_, err = os.Stat(fixture.targetPath("init.lua"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestPullAppliesASoleSingleFileFileSetOntoAFileTarget(t *testing.T) {
	pullFileSetUmask(t)
	fixture := newPullTestFixture(t)
	configurePullSingleFileTarget(t, fixture, "config/init.lua")
	accepted := []byte("synthetic single file v1")
	published := []byte("synthetic single file v2")
	require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), accepted, 0o600))

	firstBlock, firstHead := cliFileSetBlock(t, fixture.binding, 0, nil, []cliFileSetFile{
		{path: "init.lua", mode: 0o600, content: accepted},
	})
	firstCID, err := publication.RecordCID(firstBlock.Raw)
	require.NoError(t, err)
	secondBlock, secondHead := cliFileSetBlock(t, fixture.binding, 1, firstCID, []cliFileSetFile{
		{path: "published-elsewhere.lua", mode: 0o644, content: published},
	})
	context := publicationstate.SuppliedContext{
		RepositoryRevision: "synthetic-single-file-revision", RepositoryDigest: []byte{0x72},
	}
	entries := map[string][]byte{}
	for _, content := range [][]byte{accepted, published} {
		cid, err := publication.RawPayloadCID(content)
		require.NoError(t, err)
		entries[string(cid)] = content
	}
	acceptedView := publicationstate.SuppliedRepositoryView{
		Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: context, Head: firstHead,
		Snapshots: []publicationstate.SnapshotBlock{firstBlock},
	}
	movedView := publicationstate.SuppliedRepositoryView{
		Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: context, Head: secondHead,
		Snapshots: []publicationstate.SnapshotBlock{firstBlock, secondBlock},
	}
	firstReader := &pullTestReader{view: acceptedView, entries: entries}
	movedReader := &pullTestReader{view: movedView, entries: entries}

	code, stdout, stderr := runPullFileSetStep(
		t,
		fixture,
		firstReader,
		"--did",
		pullTestDID,
		"--vault",
		pullTestVaultHex(),
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: first-use\n")
	assert.Contains(
		t,
		stdout,
		"pull: reconciled changes=0 unchanged=1; the published position sequence=0 can be adopted without writing files",
	)
	assert.NotContains(t, stdout, "apply: write")
	token := pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		firstReader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", token,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "floor: revision=1 generation=1 sequence=0\n")
	require.Equal(t, accepted, readPullSingleFile(t, fixture))

	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		movedReader,
		"--did",
		pullTestDID,
		"--vault",
		pullTestVaultHex(),
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "apply: changes=1 unchanged=0\n")
	assert.Contains(t, stdout, fmt.Sprintf("apply: write . size=%d\n", len(published)))
	assert.NotContains(t, stdout, "apply: mkdir")
	token = pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		movedReader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", token,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, fmt.Sprintf("pull: applied changes=1 unchanged=0 bytes=%d\n", len(published)))
	require.Equal(t, published, readPullSingleFile(t, fixture))
	info, err := os.Lstat(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())

	before := pullTestDirectoryState(t, fixture.paths.Home)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		movedReader,
		"--did",
		pullTestDID,
		"--vault",
		pullTestVaultHex(),
	)
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "pull: matches\n", stdout)
	assert.Equal(t, before, pullTestDirectoryState(t, fixture.paths.Home), "a matching re-pull wrote a local file")
	assert.Equal(t, uint64(2), fixture.acceptedFloor(t).Revision)
}

func configurePullSingleFileTarget(t *testing.T, fixture *pullTestFixture, path string) {
	t.Helper()
	directory := fixture.paths.AppConfigDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	content := "config_version = 2\n\n[[targets]]\nid = \"files\"\nsource = \"files\"\n" +
		"\n[targets.root]\nbase = \"home\"\npath = \"" + path + "\"\nkind = \"file\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(directory, config.FileName), []byte(content), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(fixture.paths.Home, path)), 0o700))
}

func readPullSingleFile(t *testing.T, fixture *pullTestFixture) []byte {
	t.Helper()
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	return content
}

func TestPullAdoptsAFreshFileSetTargetOnConfirmation(t *testing.T) {
	pullFileSetUmask(t)
	fixture := newPullTestFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(fixture.targetPath("init.lua")), 0o700))
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "adopt: create target files (files:home/config, directory, mode review)\n")
	assert.Contains(t, stdout, "pull: adoption only; nothing local was read or changed; repeat with")
	assert.NotContains(t, stdout, "apply:")
	planned, err := config.Load(fixture.paths)
	require.NoError(t, err)
	assert.Empty(t, planned.Targets, "the unconfirmed adoption was written")
	_, statErr := os.Lstat(fixture.targetPath("init.lua"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "the unconfirmed adoption wrote a target file")

	adoptionToken := pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", adoptionToken,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "adopt: created target files (files:home/config, directory, mode review)\n")
	assert.Contains(t, stdout, "pull: plan only; nothing was applied; repeat with")
	adopted, err := config.Load(fixture.paths)
	require.NoError(t, err)
	require.Len(t, adopted.Targets, 1)
	target := adopted.Targets[0]
	assert.Equal(t, "files", target.ID)
	assert.Equal(t, model.SourceFiles, target.Source)
	assert.Equal(t, config.Review, target.Mode)
	require.NotNil(t, target.Root)
	assert.Equal(t, model.RootHome, target.Root.Base)
	assert.Equal(t, "config", target.Root.Path)
	assert.Equal(t, model.SelectionDirectory, target.Root.Kind)
	assert.Empty(t, target.Root.Exclude)
	_, statErr = os.Lstat(fixture.targetPath("init.lua"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "the adoption run applied files")

	applyToken := pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", applyToken,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, fmt.Sprintf("pull: applied changes=4 unchanged=0 bytes=%d\n",
		len("synthetic file-set init")+len("synthetic file-set options")))
	assert.Equal(t, []byte("synthetic file-set init"), readPullSingleFile(t, fixture))
	assert.Equal(t, uint64(1), fixture.acceptedFloor(t).Revision)

	code, stdout, stderr = runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "pull: matches\n", stdout)
}

func TestPullReadsNothingOutsideTheConfiguredTargetBeforeAdoption(t *testing.T) {
	fixture := newPullTestFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(fixture.targetPath("init.lua")), 0o700))
	require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), []byte("local difference"), 0o600))
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: adoption only; nothing local was read or changed; repeat with")
	assert.NotContains(t, stdout, "conflict")
	planned, err := config.Load(fixture.paths)
	require.NoError(t, err)
	assert.Empty(t, planned.Targets)

	adoptionToken := pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", adoptionToken,
	)
	require.Equal(t, 3, code, stdout)
	assert.Contains(t, stderr, "conflict")
	refused, err := config.Load(fixture.paths)
	require.NoError(t, err)
	assert.Empty(t, refused.Targets, "a refused plan adopted the target")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, []byte("local difference"), content)
}

func TestPullAdoptsAFileSetTargetWhenLocalFilesAlreadyMatch(t *testing.T) {
	pullFileSetUmask(t)
	fixture := newPullTestFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Join(fixture.paths.Home, "config", "lua", "config"), 0o755))
	require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), []byte("synthetic file-set init"), 0o600))
	require.NoError(
		t,
		os.WriteFile(fixture.targetPath("lua/config/options.lua"), []byte("synthetic file-set options"), 0o644),
	)
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: adoption only; nothing local was read or changed; repeat with")
	adoptionToken := pullTestConfirmation(t, stdout)

	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", adoptionToken,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "adopt: created target")
	assert.Contains(t, stdout, "pull: acceptance only; nothing was applied; repeat with")
	adopted, err := config.Load(fixture.paths)
	require.NoError(t, err)
	require.Len(t, adopted.Targets, 1)
	assert.Equal(t, "files", adopted.Targets[0].ID)

	acceptToken := pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", acceptToken,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "floor: revision=1")
}

func TestPullAdoptsAFileSetTargetWhoseRootDoesNotExist(t *testing.T) {
	fixture := newPullTestFixture(t)
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, stdout, "skip: target files:home/config is not configured")
	assert.Contains(t, stdout, "adopt: create target files (files:home/config, directory, mode review)")
	assert.Contains(t, stdout, "confirmation:")
	planned, err := config.Load(fixture.paths)
	require.NoError(t, err)
	assert.Empty(t, planned.Targets, "adoption alone wrote the configuration")
}

func TestPullAdoptsAFreshPackedPositionWithoutLocalConfiguration(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "adopt: create target files (files:home/config, directory, mode review)")
	assert.Contains(t, stdout.String(), "confirmation:")
	assert.NotContains(t, stderr.String(), "no target is configured")
}

func TestPullApplyAdoptionLeavesAConfiguredMachineAlone(t *testing.T) {
	configuration := config.Default()
	configuration.Targets = []config.Target{{
		ID: "settings", Source: model.SourceGNOME,
		GNOMEPolicy: &config.GNOMEPolicy{Approval: config.GNOMEApprovalPending},
	}}
	sources := pullApplySources{Configuration: configuration}
	material := pullApplyMaterial{
		FileSetTargets: []string{"files"},
		Targets: []model.Target{{
			ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
	}
	got, adoption, _, err := pullApplyAdoption(sources, material, pullApplyPlanRequest{})
	require.NoError(t, err)
	assert.Nil(t, adoption)
	assert.Equal(t, configuration, got)
}

func TestPullAdoptsAPackedFilesTargetOnConfirmation(t *testing.T) {
	pullFileSetUmask(t)
	fixture := newPullTestFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(fixture.targetPath("init.lua")), 0o700))
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	run := func(args ...string) (int, string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := 0
		command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
		code = runPullForTest(command, &code, args...)
		return code, stdout.String(), stderr.String()
	}

	code, stdout, stderr := run("--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "adopt: create target files (files:home/config, directory, mode review)\n")
	assert.Contains(t, stdout, "pull: adoption only; nothing local was read or changed; repeat with")
	planned, err := config.Load(fixture.paths)
	require.NoError(t, err)
	assert.Empty(t, planned.Targets, "the unconfirmed adoption was written")

	adoptionToken := pullTestConfirmation(t, stdout)
	code, stdout, stderr = run("--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", adoptionToken)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "adopt: created target files (files:home/config, directory, mode review)\n")
	assert.Contains(t, stdout, "pull: plan only; nothing was applied; repeat with")
	adopted, err := config.Load(fixture.paths)
	require.NoError(t, err)
	require.Len(t, adopted.Targets, 1)
	assert.Equal(t, model.RootHome, adopted.Targets[0].Root.Base)
	assert.Equal(t, "config", adopted.Targets[0].Root.Path)
	_, statErr := os.Lstat(fixture.targetPath("init.lua"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "the adoption run applied files")

	applyToken := pullTestConfirmation(t, stdout)
	code, stdout, stderr = run("--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", applyToken)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: applied changes=1 unchanged=0")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content))
	assert.Equal(t, uint64(1), fixture.acceptedFloor(t).Revision)
}

func TestPullApplyAdoptionCarriesPackedFilesAndSettingsTargets(t *testing.T) {
	paths, _ := cliEnvironment(t)
	require.NoError(t, os.MkdirAll(filepath.Join(paths.Home, "config"), 0o700))
	absent, err := config.OpenSnapshot(paths)
	require.NoError(t, err)
	sources := pullApplySources{
		Paths:         paths,
		Configuration: config.Default(),
		Token:         absent.Token,
	}
	material := pullApplyMaterial{
		Targets: []model.Target{
			{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
			},
			{
				ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion,
			},
		},
	}
	input := pullApplyPlanRequest{
		Settings: []pullSettingsSelection{{TargetID: "desktop", Categories: []string{"clock", "appearance"}}},
	}
	configuration, adoption, skipped, err := pullApplyAdoption(sources, material, input)
	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.NotNil(t, adoption)
	require.Len(t, adoption.Targets, 2)
	require.Len(t, configuration.Targets, 2)

	files := configuration.Targets[0]
	assert.Equal(t, model.SourceFiles, files.Source)
	require.NotNil(t, files.Root)
	assert.Equal(t, model.RootHome, files.Root.Base)
	assert.Equal(t, "config", files.Root.Path)
	assert.Equal(t, config.Review, files.Mode)

	desktop := configuration.Targets[1]
	assert.Equal(t, "desktop", desktop.ID)
	assert.Equal(t, model.SourceGNOME, desktop.Source)
	assert.Equal(t, config.Review, desktop.Mode)
	require.NotNil(t, desktop.GNOMEPolicy)
	keys, err := matrix.SelectCategories([]string{"appearance", "clock"})
	require.NoError(t, err)
	digest, err := matrix.KeySetDigest(keys)
	require.NoError(t, err)
	assert.Equal(t, config.GNOMEApprovalApproved, desktop.GNOMEPolicy.Approval)
	assert.Equal(t, []string{"appearance", "clock"}, desktop.GNOMEPolicy.Categories)
	assert.Equal(t, matrix.Version, desktop.GNOMEPolicy.MatrixVersion)
	assert.Equal(t, hex.EncodeToString(digest[:]), desktop.GNOMEPolicy.KeyDigest)

	binding := pullTestFileSetBinding()
	token := pullAdoptionConfirmationToken(binding, 0, false, []byte{0x01}, 0, adoption)
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 1, false, []byte{0x01}, 0, adoption),
		"the token does not bind the accepted floor revision",
	)
	widened := pullApplyPlanRequest{
		Settings: []pullSettingsSelection{{TargetID: "desktop", Categories: []string{"appearance", "clock", "fonts"}}},
	}
	_, other, _, err := pullApplyAdoption(sources, material, widened)
	require.NoError(t, err)
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 0, false, []byte{0x01}, 0, other),
		"the token does not bind the approved category set",
	)

	_, err = commitPullAdoption(context.Background(), paths, adoption)
	require.NoError(t, err)
	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 2)
}

func TestPullApplyAdoptionSkipsSettingsTargetsWithoutASelection(t *testing.T) {
	paths, _ := cliEnvironment(t)
	sources := pullApplySources{Paths: paths, Configuration: config.Default()}
	material := pullApplyMaterial{
		Targets: []model.Target{
			{ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion},
		},
	}
	configuration, adoption, skipped, err := pullApplyAdoption(sources, material, pullApplyPlanRequest{})
	require.NoError(t, err)
	assert.Nil(t, adoption)
	assert.Equal(t, config.Default(), configuration)
	require.Len(t, skipped, 1)
	assert.Contains(t, skipped[0], "settings target desktop is not configured")
	assert.Contains(t, skipped[0], "this build does not apply settings")
}

func TestPullApplyAdoptionLeavesAnIdenticalSettingsTargetAlone(t *testing.T) {
	paths, _ := cliEnvironment(t)
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance", "clock"})
	require.NoError(t, err)
	configured := config.Default()
	configured.Targets = []config.Target{{
		ID: "desktop", Source: model.SourceGNOME, GNOMEPolicy: &policy,
	}}
	sources := pullApplySources{Paths: paths, Configuration: configured}
	material := pullApplyMaterial{
		Targets: []model.Target{
			{ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion},
		},
	}
	got, adoption, skipped, err := pullApplyAdoption(sources, material, pullApplyPlanRequest{
		Settings: []pullSettingsSelection{{TargetID: "desktop", Categories: []string{"clock", "appearance"}}},
	})
	require.NoError(t, err)
	assert.Nil(t, adoption)
	assert.Empty(t, skipped)
	assert.Equal(t, configured, got)

	_, _, _, err = pullApplyAdoption(sources, material, pullApplyPlanRequest{
		Settings: []pullSettingsSelection{{TargetID: "desktop", Categories: []string{"fonts"}}},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "run dottie targets approve")
}

func TestPullSettingsSelectionsParseAndRejectDuplicates(t *testing.T) {
	selections, err := parsePullSettings([]string{"desktop=appearance,clock", "files=appearance"})
	require.NoError(t, err)
	assert.Equal(t, []pullSettingsSelection{
		{TargetID: "desktop", Categories: []string{"appearance", "clock"}},
		{TargetID: "files", Categories: []string{"appearance"}},
	}, selections)

	for _, value := range [][]string{
		{"desktop"},
		{"=appearance"},
		{"desktop="},
		{"desktop=appearance,"},
		{"desktop=appearance", "desktop=clock"},
	} {
		_, err := parsePullSettings(value)
		require.Error(t, err, "%v", value)
		assert.Contains(t, err.Error(), "usage:", "%v", value)
	}
}

func TestPullAdoptsAPackedTargetBeforePlanningIt(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "adopt: create target files (files:home/config, directory, mode review)")
	adoptionToken := pullTestConfirmation(t, stdout)

	code, stdout, stderr = runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--confirm", adoptionToken,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "adopt: created target files")
	assert.Contains(t, stdout, "confirmation:")
}

func TestPullRefusesSettingsSelectionsOnAFileSetPosition(t *testing.T) {
	fixture := newPullTestFixture(t)
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)

	code, stdout, stderr := runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--settings", "desktop=appearance",
	)
	require.Equal(t, 3, code, stdout)
	assert.Contains(t, stderr, "the published position names no settings target desktop")
}

func TestPullApplyAdoptionRefusesSettingsTargetsThatAreNotPublished(t *testing.T) {
	paths, _ := cliEnvironment(t)
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance"})
	require.NoError(t, err)
	configured := config.Default()
	configured.Targets = []config.Target{{
		ID: "desktop", Source: model.SourceGNOME, GNOMEPolicy: &policy,
	}}
	sources := pullApplySources{Paths: paths, Configuration: configured}
	material := pullApplyMaterial{
		Targets: []model.Target{
			{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
			},
		},
	}
	_, _, _, err = pullApplyAdoption(sources, material, pullApplyPlanRequest{
		Settings: []pullSettingsSelection{{TargetID: "desktop", Categories: []string{"appearance"}}},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "names no settings target desktop")
}

func TestPullApplyAdoptionRefusesARootOwnedByADifferentTargetID(t *testing.T) {
	paths, _ := cliEnvironment(t)
	require.NoError(t, os.MkdirAll(filepath.Join(paths.Home, "config"), 0o700))
	configured := config.Default()
	configured.Targets = []config.Target{{
		ID: "other", Source: model.SourceFiles,
		Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}}
	sources := pullApplySources{Paths: paths, Configuration: configured}
	material := pullApplyMaterial{
		Targets: []model.Target{{
			ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
	}
	_, _, _, err := pullApplyAdoption(sources, material, pullApplyPlanRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "shares its root with local target other")
}

func TestPullApplyAdoptionTakesFilesAndSettingsTargetsFromOnePosition(t *testing.T) {
	paths, _ := cliEnvironment(t)
	require.NoError(t, os.MkdirAll(filepath.Join(paths.Home, "synthetic"), 0o700))
	sources := pullApplySources{Paths: paths, Configuration: config.Default()}
	material := pullApplyMaterial{
		FileSetTargets: []string{"files"},
		Targets: []model.Target{
			{ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion},
			{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "synthetic", Kind: model.SelectionDirectory},
			},
		},
	}
	configuration, adoption, skipped, err := pullApplyAdoption(sources, material, pullApplyPlanRequest{
		Settings: []pullSettingsSelection{{TargetID: "desktop", Categories: []string{"appearance"}}},
	})
	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.NotNil(t, adoption)
	require.Len(t, adoption.Targets, 2)
	adopted := map[string]config.Target{}
	for _, target := range adoption.Targets {
		adopted[target.ID] = target
	}
	assert.Equal(t, model.SourceFiles, adopted["files"].Source)
	assert.Equal(t, model.SourceGNOME, adopted["desktop"].Source)
	require.NotNil(t, adopted["desktop"].GNOMEPolicy)
	require.Len(t, configuration.Targets, 2)
	assert.Equal(t, adoption.Targets, configuration.Targets)
}

func TestPullAppliesAnEntriesTargetBesideAPackedTarget(t *testing.T) {
	fixture := newPullTestFixture(t)
	directory := fixture.paths.AppConfigDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	require.NoError(t, os.WriteFile(
		filepath.Join(directory, config.FileName),
		[]byte(`config_version = 2

[[targets]]
id = "files"
source = "files"

[targets.root]
base = "home"
path = "synthetic"
kind = "directory"

[[targets]]
id = "other"
source = "files"

[targets.root]
base = "home"
path = "other"
kind = "directory"
`),
		0o600,
	))
	for _, root := range []string{"synthetic", "other"} {
		require.NoError(t, os.MkdirAll(filepath.Join(fixture.paths.Home, root), 0o700))
	}

	entryContent := []byte("synthetic nested entries content")
	entries := []publication.SnapshotEntry{
		fixtureEntryForCLI(t, "nested/app.conf", entryContent, 0o600),
	}
	packedSnapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{{
			ID: "other", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
		}},
		Entries: []model.Entry{{
			TargetID: "other",
			File: &model.FileEntry{
				Path: "packed.conf", State: model.FilePresent, Kind: model.FileRegular,
				Content: []byte("synthetic packed content"), Mode: 0o600,
			},
		}},
	}
	packed, err := packed.Pack(packedSnapshot)
	require.NoError(t, err)
	packedCID, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationID: [16]byte{0x62, 0x32},
		Segments: []publication.SnapshotSegment{
			{
				Target: model.Target{
					ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
					Root: &model.FileRoot{Base: model.RootHome, Path: "synthetic", Kind: model.SelectionDirectory},
				},
				Form: publication.SegmentFormEntries, Entries: entries,
			},
			{
				Target: packedSnapshot.Targets[0], Form: publication.SegmentFormPacked,
				Blob: publication.BlobReference{
					CID: packedCID, Size: uint64(len(packed.Payload)), MIMEType: publication.SnapshotBlobMIMEType,
				},
			},
		},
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
	view := publicationstate.SuppliedRepositoryView{
		Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: fixture.context, Head: head,
		Snapshots: []publicationstate.SnapshotBlock{{Key: key, Raw: raw}},
	}
	reader := &pullTestReader{
		view: view,
		entries: map[string][]byte{
			string(entries[0].Blob.CID): entryContent,
			string(packedCID):           packed.Payload,
		},
	}
	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	token := pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "apply: mkdir files nested")
	nested, err := os.ReadFile(filepath.Join(fixture.paths.Home, "synthetic", "nested", "app.conf"))
	require.NoError(t, err)
	assert.Equal(t, entryContent, nested)
	packedContent, err := os.ReadFile(filepath.Join(fixture.paths.Home, "other", "packed.conf"))
	require.NoError(t, err)
	assert.Equal(t, []byte("synthetic packed content"), packedContent)
}

func TestPullAppliesAPackedHeadOverAnEntriesBaseWithPackedSemantics(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")

	accepted := []byte("synthetic entries base content")
	firstEntries := []publication.SnapshotEntry{fixtureEntryForCLI(t, "init.lua", accepted, 0o600)}
	firstRecord := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationID: [16]byte{0x62, 0x41},
		Segments: []publication.SnapshotSegment{{
			Target: model.Target{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
			},
			Form: publication.SegmentFormEntries, Entries: firstEntries,
		}},
	}
	firstRaw, err := publication.EncodeSnapshot(firstRecord)
	require.NoError(t, err)
	firstCID, err := publication.RecordCID(firstRaw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)

	packedSnapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{{
			ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
		Entries: []model.Entry{
			{
				TargetID: "files",
				File: &model.FileEntry{
					Path: "init.lua", State: model.FilePresent, Kind: model.FileRegular,
					Content: accepted, Mode: 0o600,
				},
			},
			{
				TargetID: "files",
				File: &model.FileEntry{
					Path: "private", State: model.FilePresent, Kind: model.FileDirectory, Mode: 0o700,
				},
			},
			{
				TargetID: "files",
				File: &model.FileEntry{
					Path: "private/app.conf", State: model.FilePresent, Kind: model.FileRegular,
					Content: []byte("synthetic private content"), Mode: 0o600,
				},
			},
		},
	}
	packed, err := packed.Pack(packedSnapshot)
	require.NoError(t, err)
	packedCID, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	secondRecord := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationID: [16]byte{0x62, 0x42}, PublicationSeq: 1, Parent: firstCID,
		Segments: []publication.SnapshotSegment{{
			Target: packedSnapshot.Targets[0], Form: publication.SegmentFormPacked,
			Blob: publication.BlobReference{
				CID: packedCID, Size: uint64(len(packed.Payload)), MIMEType: publication.SnapshotBlobMIMEType,
			},
		}},
	}
	secondRaw, err := publication.EncodeSnapshot(secondRecord)
	require.NoError(t, err)
	secondCID, err := publication.RecordCID(secondRaw)
	require.NoError(t, err)
	secondKey, err := publication.SequenceKey(1)
	require.NoError(t, err)
	secondHead, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationSeq: 1, SnapshotCID: secondCID,
	})
	require.NoError(t, err)
	reader := &pullTestReader{
		view: publicationstate.SuppliedRepositoryView{
			Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
			SuppliedContext: fixture.context, Head: secondHead,
			Snapshots: []publicationstate.SnapshotBlock{
				{Key: key, Raw: firstRaw},
				{Key: secondKey, Raw: secondRaw},
			},
		},
		entries: map[string][]byte{
			string(firstEntries[0].Blob.CID): accepted,
			string(packedCID):                packed.Payload,
		},
	}

	code, stdout, stderr := runPullFileSetStep(t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr)
	token := pullTestConfirmation(t, stdout)
	code, stdout, stderr = runPullFileSetStep(
		t, fixture, reader, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "apply: write private/app.conf")
	content, err := os.ReadFile(fixture.targetPath("private/app.conf"))
	require.NoError(t, err)
	assert.Equal(t, []byte("synthetic private content"), content)
	info, err := os.Lstat(fixture.targetPath("private"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestPullSettingsPresetAliasParsesAndResolves(t *testing.T) {
	selections, err := parsePullSettings([]string{"desktop=@gnome", "other=appearance,clock"})
	require.NoError(t, err)
	assert.Equal(t, []pullSettingsSelection{
		{TargetID: "desktop", Preset: "gnome"},
		{TargetID: "other", Categories: []string{"appearance", "clock"}},
	}, selections)

	resolved, err := resolvePullSettingsPresets(selections)
	require.NoError(t, err)
	assert.Equal(t, []pullSettingsSelection{
		{TargetID: "desktop", Categories: []string{"appearance", "fonts", "clock"}},
		{TargetID: "other", Categories: []string{"appearance", "clock"}},
	}, resolved)

	for _, value := range [][]string{
		{"desktop=@"},
		{"desktop=@gnome,clock"},
		{"desktop=clock,@gnome"},
		{"desktop=@gnome", "desktop=clock"},
	} {
		_, err := parsePullSettings(value)
		require.Error(t, err, "%v", value)
		assert.Contains(t, err.Error(), "usage:", "%v", value)
	}
}

func TestPullSettingsPresetAliasRefusesAnUnusablePreset(t *testing.T) {
	for _, presetID := range []string{"nope", "neovim"} {
		_, err := resolvePullSettingsPresets([]pullSettingsSelection{{TargetID: "desktop", Preset: presetID}})
		require.Error(t, err, presetID)
		exit, ok := errors.AsType[urfave.ExitCoder](err)
		require.True(t, ok, presetID)
		assert.Equal(t, 3, exit.ExitCode(), presetID)
		assert.Contains(t, err.Error(), "pull refused: ", presetID)
	}
}

func TestPullAcceptsASettingsPresetAliasOnAFileSetPosition(t *testing.T) {
	fixture := newPullTestFixture(t)
	fileSet := newCLIFileSetPublication(t, fixture.binding)
	reader := fileSetTestReader(fileSet)

	code, stdout, stderr := runPullFileSetStep(
		t,
		fixture,
		reader,
		"--did", pullTestDID,
		"--vault", pullTestVaultHex(),
		"--settings", "desktop=@gnome",
	)
	require.Equal(t, 3, code, stdout)
	assert.Contains(t, stderr, "the published position names no settings target desktop")
	assert.NotContains(t, stderr, "unknown preset")
	assert.NotContains(t, stderr, "usage:")
}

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
