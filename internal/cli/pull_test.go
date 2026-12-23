package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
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
)

const pullTestDID = "did:plc:abcdefghijklmnopqrstuvwx"

const (
	pullTestBaseContent   = "synthetic pull payload"
	pullTestRemoteContent = "synthetic pull payload two"
)

type pullTestReader struct {
	mu       sync.Mutex
	view     publicationstate.SuppliedRepositoryView
	payloads map[uint64]model.Snapshot
	entries  map[string][]byte
	err      error
	reads    int
}

func (reader *pullTestReader) ReadEntry(
	ctx context.Context,
	reference publication.BlobReference,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if content, ok := reader.entries[string(reference.CID)]; ok {
		return bytes.Clone(content), nil
	}
	for _, snapshot := range reader.payloads {
		for _, target := range snapshot.Targets {
			packed, err := packed.PackTarget(snapshot, target.ID)
			if err == nil && packedCIDMatches(packed.Payload, reference) {
				return bytes.Clone(packed.Payload), nil
			}
		}
		for _, entry := range snapshot.Entries {
			if entry.File == nil || entry.File.Kind != model.FileRegular {
				continue
			}
			cid, err := publication.RawPayloadCID(entry.File.Content)
			if err == nil && bytes.Equal(cid, reference.CID) {
				return bytes.Clone(entry.File.Content), nil
			}
		}
	}
	return nil, errors.New("synthetic publication payload is unavailable")
}

func packedCIDMatches(payload []byte, reference publication.BlobReference) bool {
	cid, err := publication.RawPayloadCID(payload)
	return err == nil && bytes.Equal(cid, reference.CID) && uint64(len(payload)) == reference.Size
}

func (reader *pullTestReader) ReadPayload(
	ctx context.Context,
	record publication.SnapshotRecord,
) (model.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return model.Snapshot{}, err
	}
	snapshot, ok := reader.payloads[record.PublicationSeq]
	if !ok {
		return model.Snapshot{}, errors.New("synthetic payload is unavailable")
	}
	return snapshot, nil
}

func (reader *pullTestReader) ReadView(ctx context.Context) (publicationstate.SuppliedRepositoryView, error) {
	if err := ctx.Err(); err != nil {
		return publicationstate.SuppliedRepositoryView{}, err
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.reads++
	if reader.err != nil {
		return publicationstate.SuppliedRepositoryView{}, reader.err
	}
	return reader.view, nil
}

func (reader *pullTestReader) count() int {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	return reader.reads
}

type pullTestViewFailureError struct {
	reason string
	cause  error
}

func (failure pullTestViewFailureError) Error() string { return "synthetic provider view failure" }

func (failure pullTestViewFailureError) Unwrap() error { return failure.cause }

func (failure pullTestViewFailureError) Reason() string { return failure.reason }

type pullTestFixture struct {
	paths    platform.Paths
	binding  publicationstate.Binding
	payload  []byte
	snapshot model.Snapshot
	context  publicationstate.SuppliedContext
	block    publicationstate.SnapshotBlock
	record   publication.SnapshotRecord
	head     []byte
}

func newPullTestFixture(t *testing.T) *pullTestFixture {
	t.Helper()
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
		require.NoError(t, os.Chmod(directory, 0o700))
	}
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + binding.AccountDID
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{
			{
				ID:            "files",
				Source:        model.SourceFiles,
				SourceVersion: model.SourceVersion,
				Root:          &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
			},
		},
		Entries: []model.Entry{
			{
				TargetID: "files",
				File: &model.FileEntry{
					Path:    "init.lua",
					State:   model.FilePresent,
					Kind:    model.FileRegular,
					Content: []byte(pullTestBaseContent),
					Mode:    0o600,
				},
			},
		},
	}
	packed, err := packed.Pack(snapshot)
	require.NoError(t, err)
	block, record := pullTestSnapshot(t, binding, snapshot, 0, nil)
	return &pullTestFixture{
		paths:    paths,
		binding:  binding,
		payload:  packed.Payload,
		snapshot: snapshot,
		context: publicationstate.SuppliedContext{
			RepositoryRevision: "synthetic-pull-revision",
			RepositoryDigest:   []byte{0x51, 0x52, 0x53},
		},
		block:  block,
		record: record,
		head:   pullTestHead(t, binding, block, record),
	}
}

func pullTestSnapshot(
	t *testing.T,
	binding publicationstate.Binding,
	snapshot model.Snapshot,
	sequence uint64,
	parent []byte,
) (publicationstate.SnapshotBlock, publication.SnapshotRecord) {
	t.Helper()
	segments := make([]publication.SnapshotSegment, 0, len(snapshot.Targets))
	for _, target := range snapshot.Targets {
		packed, err := packed.PackTarget(snapshot, target.ID)
		require.NoError(t, err)
		segments = append(segments, pullTestPackedSegment(t, target, packed.Payload))
	}
	return pullTestRecordFromSegments(t, binding, segments, sequence, parent)
}

func pullTestSnapshotFromPayload(
	t *testing.T,
	binding publicationstate.Binding,
	target model.Target,
	payload []byte,
	sequence uint64,
	parent []byte,
) (publicationstate.SnapshotBlock, publication.SnapshotRecord) {
	t.Helper()
	return pullTestRecordFromSegments(
		t, binding, []publication.SnapshotSegment{pullTestPackedSegment(t, target, payload)}, sequence, parent,
	)
}

func pullTestPackedSegment(t *testing.T, target model.Target, payload []byte) publication.SnapshotSegment {
	t.Helper()
	blobCID, err := publication.RawPayloadCID(payload)
	require.NoError(t, err)
	return publication.SnapshotSegment{
		Target: target, Form: publication.SegmentFormPacked,
		Blob: publication.BlobReference{
			CID: blobCID, Size: uint64(len(payload)), MIMEType: publication.SnapshotBlobMIMEType,
		},
	}
}

func pullTestRecordFromSegments(
	t *testing.T,
	binding publicationstate.Binding,
	segments []publication.SnapshotSegment,
	sequence uint64,
	parent []byte,
) (publicationstate.SnapshotBlock, publication.SnapshotRecord) {
	t.Helper()
	record := publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          binding.Vault,
		PublicationSeq: sequence,
		Parent:         parent,
		Segments:       segments,
	}
	binary.BigEndian.PutUint64(record.PublicationID[8:], sequence+1)
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	key, err := publication.SequenceKey(sequence)
	require.NoError(t, err)
	return publicationstate.SnapshotBlock{Key: key, Raw: raw}, record
}

func pullTestHead(
	t *testing.T,
	binding publicationstate.Binding,
	block publicationstate.SnapshotBlock,
	record publication.SnapshotRecord,
) []byte {
	t.Helper()
	cid, err := publication.RecordCID(block.Raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: binding.Vault,
		PublicationSeq: record.PublicationSeq, SnapshotCID: cid,
	})
	require.NoError(t, err)
	return head
}

func pullTestFilesTarget() model.Target {
	return model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
}

func (fixture *pullTestFixture) observation() publicationstate.Observation {
	return publicationstate.Observation{
		Origin: fixture.binding, SuppliedContext: fixture.context, Head: bytes.Clone(fixture.head),
		Snapshots: []publicationstate.SnapshotBlock{{Key: fixture.block.Key, Raw: bytes.Clone(fixture.block.Raw)}},
	}
}

func (fixture *pullTestFixture) view() publicationstate.SuppliedRepositoryView {
	return publicationstate.SuppliedRepositoryView{
		Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: fixture.context, Head: bytes.Clone(fixture.head),
		Snapshots: []publicationstate.SnapshotBlock{{Key: fixture.block.Key, Raw: bytes.Clone(fixture.block.Raw)}},
	}
}

func (fixture *pullTestFixture) divergedView(t *testing.T) publicationstate.SuppliedRepositoryView {
	t.Helper()
	payload := append(bytes.Clone(fixture.payload), 0x00)
	block, record := pullTestSnapshotFromPayload(
		t, fixture.binding, pullTestFilesTarget(), payload, 0, nil,
	)
	return publicationstate.SuppliedRepositoryView{
		Origin: fixture.binding,
		Scope:  publicationstate.ViewScopeWholeRepository,
		SuppliedContext: publicationstate.SuppliedContext{
			RepositoryRevision: "synthetic-pull-revision",
			RepositoryDigest:   []byte{0x51, 0x52, 0x53},
		},
		Head:      pullTestHead(t, fixture.binding, block, record),
		Snapshots: []publicationstate.SnapshotBlock{{Key: block.Key, Raw: block.Raw}},
	}
}

func (fixture *pullTestFixture) openStore(t *testing.T) *publicationstate.Store {
	t.Helper()
	require.NoError(t, os.MkdirAll(fixture.paths.PublicationStateDir(), 0o700))
	require.NoError(t, os.Chmod(fixture.paths.PublicationStateDir(), 0o700))
	store, err := publicationstate.Open(fixture.paths.PublicationStateDir(), fixture.binding)
	require.NoError(t, err)
	return store
}

func (fixture *pullTestFixture) accept(t *testing.T) {
	t.Helper()
	store := fixture.openStore(t)
	observation := fixture.observation()
	proposal, err := store.Prepare(context.Background(), publicationstate.ModeFirstUse, observation, fixture.payload)
	require.NoError(t, err)
	_, err = store.Accept(
		context.Background(),
		publicationstate.ModeFirstUse,
		proposal.StateToken,
		observation,
		fixture.payload,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func (fixture *pullTestFixture) payloads() map[uint64]model.Snapshot {
	return map[uint64]model.Snapshot{fixture.record.PublicationSeq: fixture.snapshot}
}

func pullTestFileEntry(path, content string) model.Entry {
	return model.Entry{
		TargetID: "files",
		File: &model.FileEntry{
			Path:    path,
			State:   model.FilePresent,
			Kind:    model.FileRegular,
			Content: []byte(content),
			Mode:    0o600,
		},
	}
}

func pullTestFileTombstone(path string) model.Entry {
	return model.Entry{TargetID: "files", File: &model.FileEntry{Path: path, State: model.FileDeleted}}
}

func (fixture *pullTestFixture) acceptSnapshot(t *testing.T, snapshot model.Snapshot) {
	t.Helper()
	packed, err := packed.Pack(snapshot)
	require.NoError(t, err)
	block, record := pullTestSnapshot(t, fixture.binding, snapshot, 0, nil)
	fixture.payload = packed.Payload
	fixture.snapshot = snapshot
	fixture.block = block
	fixture.record = record
	fixture.head = pullTestHead(t, fixture.binding, block, record)
	fixture.accept(t)
}

func (fixture *pullTestFixture) advancedView(
	t *testing.T,
	content string,
) (publicationstate.SuppliedRepositoryView, map[uint64]model.Snapshot) {
	t.Helper()
	return fixture.viewFromEntries(t, []model.Entry{pullTestFileEntry("init.lua", content)})
}

func (fixture *pullTestFixture) viewFromEntries(
	t *testing.T,
	entries []model.Entry,
) (publicationstate.SuppliedRepositoryView, map[uint64]model.Snapshot) {
	t.Helper()
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: fixture.snapshot.Targets,
		Entries: entries,
	}
	parent, err := publication.RecordCID(fixture.block.Raw)
	require.NoError(t, err)
	block, record := pullTestSnapshot(t, fixture.binding, snapshot, fixture.record.PublicationSeq+1, parent)
	view := publicationstate.SuppliedRepositoryView{
		Origin:          fixture.binding,
		Scope:           publicationstate.ViewScopeWholeRepository,
		SuppliedContext: fixture.context,
		Head:            pullTestHead(t, fixture.binding, block, record),
		Snapshots: []publicationstate.SnapshotBlock{
			{Key: fixture.block.Key, Raw: bytes.Clone(fixture.block.Raw)},
			block,
		},
	}
	payloads := map[uint64]model.Snapshot{
		fixture.record.PublicationSeq: fixture.snapshot,
		record.PublicationSeq:         snapshot,
	}
	return view, payloads
}

func (fixture *pullTestFixture) writeBaseFile(t *testing.T) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(fixture.targetPath("init.lua")), 0o700))
	require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), []byte(pullTestBaseContent), 0o600))
}

func (fixture *pullTestFixture) unselectedTargetView(
	t *testing.T,
	content string,
) (publicationstate.SuppliedRepositoryView, map[uint64]model.Snapshot) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(fixture.paths.Home, "other"), []byte("blocking file"), 0o600))
	snapshot := fixture.snapshot
	snapshot.Targets = append(append([]model.Target(nil), fixture.snapshot.Targets...), model.Target{
		ID:            "other",
		Source:        model.SourceFiles,
		SourceVersion: model.SourceVersion,
		Root:          &model.FileRoot{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	})
	snapshot.Entries = append(append([]model.Entry(nil), fixture.snapshot.Entries...), model.Entry{
		TargetID: "other",
		File: &model.FileEntry{
			Path:    "note.txt",
			State:   model.FilePresent,
			Kind:    model.FileRegular,
			Content: []byte(content),
			Mode:    0o600,
		},
	})
	parent, err := publication.RecordCID(fixture.block.Raw)
	require.NoError(t, err)
	block, record := pullTestSnapshot(t, fixture.binding, snapshot, fixture.record.PublicationSeq+1, parent)
	view := publicationstate.SuppliedRepositoryView{
		Origin:          fixture.binding,
		Scope:           publicationstate.ViewScopeWholeRepository,
		SuppliedContext: fixture.context,
		Head:            pullTestHead(t, fixture.binding, block, record),
		Snapshots: []publicationstate.SnapshotBlock{
			{Key: fixture.block.Key, Raw: bytes.Clone(fixture.block.Raw)},
			block,
		},
	}
	payloads := map[uint64]model.Snapshot{
		fixture.record.PublicationSeq: fixture.snapshot,
		record.PublicationSeq:         snapshot,
	}
	return view, payloads
}

func (fixture *pullTestFixture) configure(t *testing.T, mode config.Mode) {
	t.Helper()
	fixture.configureRoot(t, mode, "config")
}

func (fixture *pullTestFixture) configureRoot(t *testing.T, mode config.Mode, root string) {
	t.Helper()
	directory := fixture.paths.AppConfigDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	content := "config_version = 2\n\n[[targets]]\nid = \"files\"\nsource = \"files\"\n"
	if mode != "" {
		content += "mode = \"" + string(mode) + "\"\n"
	}
	content += "\n[targets.root]\nbase = \"home\"\npath = \"" + root + "\"\nkind = \"directory\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(directory, config.FileName), []byte(content), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(fixture.paths.Home, root), 0o700))
}

func (fixture *pullTestFixture) targetPath(name string) string {
	return filepath.Join(fixture.paths.Home, "config", name)
}

func pullTestConfirmation(t *testing.T, output string) string {
	t.Helper()
	match := regexp.MustCompile(`(?m)^confirmation: ([0-9a-f]{64})$`).FindStringSubmatch(output)
	require.Len(t, match, 2)
	return match[1]
}

func newPullTestCommand(
	t *testing.T,
	fixture *pullTestFixture,
	stdout, stderr io.Writer,
	exitCode *int,
	session *atproto.Session,
	sessionErr error,
	reader *pullTestReader,
	factoryCalls *int,
) *urfave.Command {
	t.Helper()
	return newPullTestCommandWithDIDs(
		t,
		fixture,
		stdout,
		stderr,
		exitCode,
		session,
		sessionErr,
		reader,
		factoryCalls,
		pushTestDIDs(pullTestDID),
	)
}

func newPullTestCommandWithDIDs(
	t *testing.T,
	fixture *pullTestFixture,
	stdout, stderr io.Writer,
	exitCode *int,
	session *atproto.Session,
	sessionErr error,
	reader *pullTestReader,
	factoryCalls *int,
	dids accountDIDSource,
) *urfave.Command {
	t.Helper()
	return newPullTestCommandWithVaults(
		t,
		fixture,
		stdout,
		stderr,
		exitCode,
		session,
		sessionErr,
		reader,
		factoryCalls,
		dids,
		func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
			return service.PublishedVault{Vault: fixture.binding.Vault}, nil
		},
	)
}

func newPullTestCommandWithVaults(
	t *testing.T,
	fixture *pullTestFixture,
	stdout, stderr io.Writer,
	exitCode *int,
	session *atproto.Session,
	sessionErr error,
	reader *pullTestReader,
	factoryCalls *int,
	dids accountDIDSource,
	vaults pullVaultFactory,
) *urfave.Command {
	t.Helper()
	t.Setenv("HOME", fixture.paths.Home)
	t.Setenv("XDG_CONFIG_HOME", fixture.paths.ConfigHome)
	t.Setenv("XDG_STATE_HOME", fixture.paths.StateHome)
	t.Setenv("XDG_CACHE_HOME", fixture.paths.CacheHome)
	t.Setenv("XDG_DATA_HOME", fixture.paths.DataHome)
	sessions := func(context.Context, *urfave.Command) (pushSession, error) {
		if sessionErr != nil {
			return pushSession{}, sessionErr
		}
		return pushSession{Session: session}, nil
	}
	remotes := func(context.Context, *urfave.Command, pushSession, publicationstate.Binding) (pullRemote, error) {
		if factoryCalls != nil {
			*factoryCalls++
		}
		return pullRemote{Reader: reader, Entry: reader.ReadEntry, Close: func() {}}, nil
	}
	return newPullCommand(
		stdout,
		stderr,
		exitCode,
		sessions,
		remotes,
		vaults,
		productionPullApplySourcesFactory(os.Getenv, manualGNOMESettings()),
		dids,
		os.Getenv,
	)
}

func runPullForTest(command *urfave.Command, exitCode *int, args ...string) int {
	ctx := context.Background()
	arguments := append([]string{"dottie", "pull"}, args...)
	if err := command.Run(ctx, arguments); err != nil && *exitCode == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return *exitCode
}

func pullTestSession() *atproto.Session {
	return &atproto.Session{DID: pullTestDID, Scopes: atproto.VaultScopes()}
}

func pullTestVaultHex() string {
	vault := [32]byte{0x62}
	return hex.EncodeToString(vault[:])
}

func pullTestDirectoryState(t *testing.T, directory string) []string {
	t.Helper()
	var entries []string
	walkErr := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(directory, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			entries = append(entries, relative+"/"+info.Mode().String())
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(data)
		entries = append(entries, fmt.Sprintf("%s=%d:%x:%s", relative, info.Size(), digest, info.Mode().String()))
		return nil
	})
	require.NoError(t, walkErr)
	sort.Strings(entries)
	return entries
}

func TestPullComparisonClassifiesTheFloorAgainstTheValidatedView(t *testing.T) {
	fixture := newPullTestFixture(t)
	recordCID, err := publication.RecordCID(fixture.block.Raw)
	require.NoError(t, err)
	accepted := publicationstate.Floor{
		RecordCID: recordCID,
		Segments:  cliRecordSummaries(t, fixture.record),
	}
	for _, test := range []struct {
		name  string
		floor publicationstate.Floor
		view  publicationstate.SuppliedRepositoryView
		want  pullFinding
	}{
		{name: "matching record and payload size", floor: accepted, view: fixture.view(), want: pullFinding{Kind: pullFindingMatches}},
		{name: "empty provider records", floor: accepted, view: publicationstate.SuppliedRepositoryView{}, want: pullFinding{Kind: pullFindingAbsent}},
		{name: "different record", floor: publicationstate.Floor{RecordCID: []byte{0x01, 0x02}}, view: fixture.view(),
			want: pullFinding{Kind: pullFindingDiverges, Reason: pullDivergenceRecordCID}},
		{name: "different payload segment", floor: func() publicationstate.Floor {
			changed := publicationstate.Floor{
				RecordCID: recordCID, Segments: cliRecordSummaries(t, fixture.record),
			}
			changed.Segments[0].BlobSize++
			return changed
		}(), view: fixture.view(),
			want: pullFinding{Kind: pullFindingDiverges, Reason: pullDivergencePayloadForm}},
		{name: "undecodable provider record", floor: accepted,
			view: publicationstate.SuppliedRepositoryView{Snapshots: []publicationstate.SnapshotBlock{{Key: fixture.block.Key, Raw: []byte("not a snapshot record")}}},
			want: pullFinding{Kind: pullFindingUnreadable, Reason: pullReasonRecord}},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, comparePullPosition(test.floor, test.view))
		})
	}
}

func TestPullRendersOneLinePerFinding(t *testing.T) {
	assert.Equal(t, "pull: matches\n", renderPullFinding(pullFinding{Kind: pullFindingMatches}))
	assert.Equal(t, "pull: absent\n", renderPullFinding(pullFinding{Kind: pullFindingAbsent}))
	assert.Equal(
		t,
		"pull: diverges (record_cid)\n",
		renderPullFinding(pullFinding{Kind: pullFindingDiverges, Reason: pullDivergenceRecordCID}),
	)
	assert.Equal(
		t,
		"pull: unreadable (locked)\n",
		renderPullFinding(pullFinding{Kind: pullFindingUnreadable, Reason: "locked"}),
	)
	assert.Equal(
		t,
		"pull: unreadable (a\\x1B[2Jb)\n",
		renderPullFinding(pullFinding{Kind: pullFindingUnreadable, Reason: "a\x1b[2Jb"}),
	)
}

func TestPullReportsAMatchingPositionAndWritesNothing(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	before := pullTestDirectoryState(t, fixture.paths.PublicationStateDir())
	reader := &pullTestReader{view: fixture.view()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code)
	assert.Equal(t, "pull: matches\n", stdout.String())
	assert.Empty(t, stderr.String())
	assert.Equal(t, 1, reader.count())
	assert.Equal(
		t,
		before,
		pullTestDirectoryState(t, fixture.paths.PublicationStateDir()),
		"the inspection changed the position store",
	)
	assert.NotContains(t, stdout.String(), fixture.paths.Home)
	assert.NotContains(t, stdout.String(), pullTestVaultHex())
	assert.NotContains(t, stdout.String(), pullTestDID)
}

func TestPullReportsAbsentWhenTheProviderHoldsNoRecords(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{view: publicationstate.SuppliedRepositoryView{}}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code)
	assert.Equal(t, "pull: absent\n", stdout.String())
	assert.Empty(t, stderr.String())
}

func TestPullReportsDivergenceAsAFindingNotAFailure(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{view: fixture.divergedView(t)}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code)
	assert.Equal(t, "pull: diverges (record_cid)\n", stdout.String())
	assert.Empty(t, stderr.String())
}

func TestPullReportsAnAmbiguousProviderReadAsIndeterminate(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{err: pullTestViewFailureError{reason: "revision", cause: atproto.ErrAmbiguousTransport}}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 4, code)
	assert.Equal(t, "pull: unreadable (revision)\n", stdout.String())
	assert.Contains(t, stderr.String(), "indeterminate")
}

func TestPullRefusesAProviderViewItCannotValidate(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{err: pullTestViewFailureError{reason: "chain"}}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: unreadable (chain)\n", stdout.String())
	assert.Contains(t, stderr.String(), "pull refused")
}

func TestPullUsesAClosedReasonVocabularyForUnclassifiedFailures(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	reader := &pullTestReader{err: errors.New("synthetic provider failure with /absolute/path/and token-secret")}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: unreadable (view)\n", stdout.String())
	assert.NotContains(t, stdout.String(), "token-secret")
	assert.NotContains(t, stderr.String(), "token-secret")
	assert.NotContains(t, stderr.String(), "/absolute/path")
}

func TestPullOffersAcceptanceForANewcomerWhoseFilesAlreadyMatch(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := pullTestDirectoryState(t, fixture.paths.Home)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "pull: first-use\n")
	assert.Contains(t, stdout.String(), "the published position sequence=0 can be adopted without writing files")
	assert.Contains(t, stdout.String(), "acceptance only; nothing was applied")
	token := pullTestConfirmation(t, stdout.String())
	assert.Equal(
		t,
		before,
		pullTestDirectoryState(t, fixture.paths.Home),
		"the unconfirmed acceptance wrote a local file",
	)
	store := fixture.openStore(t)
	_, present, err := store.Load(context.Background())
	require.NoError(t, err)
	assert.False(t, present, "the unconfirmed acceptance created a floor")
	require.NoError(t, store.Close())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "can be adopted without writing files")
	assert.Equal(
		t,
		before,
		pullTestDirectoryState(t, fixture.paths.Home),
		"the confirmed acceptance wrote a local file",
	)
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, fixture.record.PublicationSeq, accepted.Sequence)
	assert.Contains(
		t,
		stdout.String(),
		fmt.Sprintf(
			"floor: revision=%d generation=%d sequence=%d\n",
			accepted.Revision,
			accepted.Generation,
			accepted.Sequence,
		),
	)

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(t, "pull: matches\n", stdout.String())
}

type pullAcceptanceObservationContext struct {
	context.Context

	observe func()
}

func (ctx pullAcceptanceObservationContext) Err() error {
	ctx.observe()
	return ctx.Context.Err()
}

func TestPullAcceptanceOnlyHoldsTheApplyLeaseDuringTheFloorTransaction(t *testing.T) {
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
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "pull: diverges (record_cid)\n")
	assert.Contains(t, stdout.String(), "can be adopted without writing files")
	token := pullTestConfirmation(t, stdout.String())
	assert.Equal(t, before.Revision, fixture.acceptedFloor(t).Revision, "the unconfirmed acceptance advanced the floor")

	directory := fixture.paths.PublicationStateDir()
	leasePath := filepath.Join(directory, "journal.db.apply.lock")
	payload, err := packed.PackTarget(payloads[before.Sequence+1], "other")
	require.NoError(t, err)
	nextPayload := filepath.Join(directory, "payloads", fmt.Sprintf("%x.payload", sha256.Sum256(payload.Payload)))
	_, err = os.Stat(nextPayload)
	require.ErrorIs(t, err, os.ErrNotExist)

	// The transaction checks ctx.Err before commit, after writing the floor rows and linking new custody material.
	leaseAttempt := make(chan error, 1)
	observeLease := sync.OnceFunc(func() {
		lease, err := platform.LockFile(leasePath)
		if lease != nil {
			assert.NoError(t, lease.Close())
		}
		leaseAttempt <- err
	})
	ctx := pullAcceptanceObservationContext{Context: t.Context(), observe: func() {
		if _, err := os.Stat(nextPayload); !errors.Is(err, os.ErrNotExist) && assert.NoError(t, err) {
			observeLease()
		}
	}}

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	err = command.Run(ctx, []string{
		"dottie", "pull", "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	})
	require.NoError(t, err, stderr.String())
	require.Equal(t, 0, code, stderr.String())
	select {
	case err := <-leaseAttempt:
		require.ErrorIs(t, err, syscall.EWOULDBLOCK, "the apply lease was not held during acceptance")
	default:
		require.FailNow(t, "acceptance did not reach the lease observation")
	}
	lease, err := platform.LockFile(leasePath)
	require.NoError(t, err, "acceptance did not release the apply lease")
	assert.NoError(t, lease.Close())

	accepted := fixture.acceptedFloor(t)
	expectedCID, err := publication.RecordCID(view.Snapshots[1].Raw)
	require.NoError(t, err)
	assert.Equal(t, expectedCID, accepted.RecordCID)
	assert.Equal(t, view.Snapshots[1].Key, accepted.SnapshotKey)
	assert.Equal(t, before.Revision+1, accepted.Revision)
	assert.Equal(t, before.Generation, accepted.Generation)
	assert.Equal(t, before.Sequence+1, accepted.Sequence)
	assert.Contains(
		t,
		stdout.String(),
		fmt.Sprintf(
			"floor: revision=%d generation=%d sequence=%d\n",
			accepted.Revision,
			accepted.Generation,
			accepted.Sequence,
		),
	)
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content))
}

func TestPullRefusesAnAcceptanceTokenForAChangedPublication(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.unselectedTargetView(t, "synthetic first published position")
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	token := pullTestConfirmation(t, stdout.String())

	changedView, changedPayloads := fixture.unselectedTargetView(t, "synthetic changed published position")
	reader = &pullTestReader{view: changedView, payloads: changedPayloads}
	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "the reviewed acceptance is stale or bound to a different observation")
	assert.NotContains(t, stdout.String(), "floor: revision=")
	store := fixture.openStore(t)
	_, present, err := store.Load(context.Background())
	require.NoError(t, err)
	assert.False(t, present, "a stale acceptance token created a floor")
	require.NoError(t, store.Close())
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a stale acceptance token wrote a local file")
}

func TestPullRefusesAcceptanceWhenTheLocalCaptureIsIncomplete(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	require.NoError(t, syscall.Mkfifo(fixture.targetPath("pipe"), 0o600))
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "capture_incomplete")
	assert.NotContains(t, stdout.String(), "confirmation:")
	assert.NotContains(t, stdout.String(), "can be adopted without writing files")
	store := fixture.openStore(t)
	_, present, err := store.Load(context.Background())
	require.NoError(t, err)
	assert.False(t, present, "an incomplete capture created a floor")
	require.NoError(t, store.Close())
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content))
}

func TestPullPrintsTheApplyPlanAndAppliesOnlyThePreparedToken(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "pull: diverges (record_cid)\n")
	assert.Contains(t, stdout.String(), "apply: changes=1 unchanged=0\n")
	assert.Contains(t, stdout.String(), fmt.Sprintf("apply: write init.lua size=%d\n", len(pullTestRemoteContent)))
	assert.Contains(t, stdout.String(), "pull: plan only; nothing was applied; repeat with --confirm ")
	assert.NotContains(t, stdout.String(), "pull: applied")
	target := fixture.targetPath("init.lua")
	content, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "the unconfirmed plan changed a target file")
	token := pullTestConfirmation(t, stdout.String())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(
		t,
		stdout.String(),
		fmt.Sprintf("pull: applied changes=1 unchanged=0 bytes=%d\n", len(pullTestRemoteContent)),
	)
	content, err = os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, pullTestRemoteContent, string(content))
	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestPullAppliesNothingWhenTheProviderMatchesTheFloor(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(t, "pull: matches\n", stdout.String())
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content))
}

func TestPullRefusesAConfirmationWhosePlanChanged(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	firstView, firstPayloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: firstView, payloads: firstPayloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	token := pullTestConfirmation(t, stdout.String())

	secondView, secondPayloads := fixture.advancedView(t, "synthetic pull payload three")
	reader = &pullTestReader{view: secondView, payloads: secondPayloads}
	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "stale or bound to a different vault")
	assert.Contains(t, stdout.String(), "apply: changes=1 unchanged=0\n")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a stale confirmation applied the plan")
}

func TestPullRefusesABackupOnlySelectionWithoutApplying(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, config.BackupOnly)
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "backup-only")
	assert.NotContains(t, stdout.String(), "confirmation:")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content))
}

func TestPullSurfacesAnApplyLeaseRefusal(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	token := pullTestConfirmation(t, stdout.String())

	journal, err := publicationstate.OpenJournal(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	lease, err := journal.AcquireApplyLease(context.Background())
	require.NoError(t, err)
	require.NoError(t, journal.Close())
	defer func() { assert.NoError(t, lease.Close()) }()

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "apply_lease_held")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content))
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision)
	assert.Equal(t, before.RecordCID, accepted.RecordCID)
}

func runPullForConflictDetail(
	t *testing.T,
	fixture *pullTestFixture,
	view publicationstate.SuppliedRepositoryView,
	payloads map[uint64]model.Snapshot,
) (int, string, string) {
	t.Helper()
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	return code, stdout.String(), stderr.String()
}

func assertPullConflictDetailRedacted(t *testing.T, fixture *pullTestFixture, output string) {
	t.Helper()
	assert.NotContains(t, output, fixture.paths.Home, "the conflict detail printed an absolute path")
	assert.NotContains(t, output, pullTestVaultHex(), "the conflict detail printed the vault")
	assert.NotContains(t, output, pullTestDID, "the conflict detail printed the account DID")
}

func TestPullRefusesTwoConflictingEntriesAndNamesBothOfThem(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.acceptSnapshot(t, model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: fixture.snapshot.Targets,
		Entries: []model.Entry{
			pullTestFileEntry("extra.txt", pullTestBaseContent),
			pullTestFileEntry("init.lua", pullTestBaseContent),
		},
	})
	fixture.configure(t, "")
	before := pullTestDirectoryState(t, fixture.paths.PublicationStateDir())
	require.NoError(t, os.WriteFile(fixture.targetPath("extra.txt"), []byte("synthetic local extra"), 0o600))
	require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), []byte("synthetic local init"), 0o600))
	view, payloads := fixture.viewFromEntries(t, []model.Entry{
		pullTestFileEntry("extra.txt", "synthetic remote extra"),
		pullTestFileEntry("init.lua", pullTestRemoteContent),
	})

	code, stdout, stderr := runPullForConflictDetail(t, fixture, view, payloads)

	require.Equal(t, 3, code)
	assert.Equal(
		t,
		"  files  extra.txt  both-modified\n  files  init.lua  both-modified\n"+
			"dottie: pull refused: the apply plan is unusable (apply-plan/plan_conflict); nothing was changed\n",
		stderr,
	)
	assertPullConflictDetailRedacted(t, fixture, stderr)
	assert.NotContains(t, stdout, "confirmation:", "a conflicting pull offered an apply token")
	assert.NotContains(t, stdout, "pull: applied", "a conflicting pull published an apply report")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, "synthetic local init", string(content), "a conflicting pull applied the plan")
	assert.Equal(t, before, pullTestDirectoryState(t, fixture.paths.PublicationStateDir()))
	assert.Equal(t, uint64(1), fixture.acceptedFloor(t).Revision)
}

func TestPullConflictDetailNamesADeletedSideAgainstAChangedSide(t *testing.T) {
	t.Run("local deletion", func(t *testing.T) {
		fixture := newPullTestFixture(t)
		fixture.accept(t)
		fixture.configure(t, "")
		view, payloads := fixture.advancedView(t, pullTestRemoteContent)

		code, _, stderr := runPullForConflictDetail(t, fixture, view, payloads)

		require.Equal(t, 3, code)
		assert.Equal(
			t,
			"  files  init.lua  deleted-vs-changed\n"+
				"dottie: pull refused: the apply plan is unusable (apply-plan/plan_conflict); nothing was changed\n",
			stderr,
		)
		assertPullConflictDetailRedacted(t, fixture, stderr)
	})
	t.Run("remote deletion", func(t *testing.T) {
		fixture := newPullTestFixture(t)
		fixture.accept(t)
		fixture.configure(t, "")
		require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), []byte("synthetic local edit"), 0o600))
		view, payloads := fixture.viewFromEntries(t, []model.Entry{pullTestFileTombstone("init.lua")})

		code, _, stderr := runPullForConflictDetail(t, fixture, view, payloads)

		require.Equal(t, 3, code)
		assert.Equal(
			t,
			"  files  init.lua  deleted-vs-changed\n"+
				"dottie: pull refused: the apply plan is unusable (apply-plan/plan_conflict); nothing was changed\n",
			stderr,
		)
		assertPullConflictDetailRedacted(t, fixture, stderr)
		content, err := os.ReadFile(fixture.targetPath("init.lua"))
		require.NoError(t, err)
		assert.Equal(t, "synthetic local edit", string(content), "a conflicting pull applied the plan")
	})
}

func TestPullConflictDetailNamesAFirstUseConflictWithoutABase(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)

	code, _, stderr := runPullForConflictDetail(t, fixture, view, payloads)

	require.Equal(t, 3, code)
	assert.Equal(
		t,
		"  files  init.lua  base-missing\n"+
			"dottie: pull refused: the apply plan is unusable (apply-plan/plan_conflict); nothing was changed\n",
		stderr,
	)
	assertPullConflictDetailRedacted(t, fixture, stderr)
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a conflicting first-use pull applied the plan")
}

func TestPullConflictDetailCapsTheListAndCountsTheRemainder(t *testing.T) {
	const conflictCount = publicationApplyConflictLimit + 1
	entries := make([]model.Entry, 0, conflictCount)
	for index := range conflictCount {
		path := fmt.Sprintf("conflict-%02d.txt", index)
		entries = append(entries, pullTestFileEntry(path, "synthetic base "+path))
	}
	fixture := newPullTestFixture(t)
	fixture.acceptSnapshot(t, model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: fixture.snapshot.Targets,
		Entries: entries,
	})
	fixture.configure(t, "")
	remote := make([]model.Entry, 0, conflictCount)
	expected := make([]string, 0, publicationApplyConflictLimit+2)
	for index := range conflictCount {
		path := fmt.Sprintf("conflict-%02d.txt", index)
		require.NoError(t, os.WriteFile(fixture.targetPath(path), []byte("synthetic local "+path), 0o600))
		remote = append(remote, pullTestFileEntry(path, "synthetic remote "+path))
		if index < publicationApplyConflictLimit {
			expected = append(expected, "  files  "+path+"  both-modified")
		}
	}
	expected = append(expected, "  and 1 more conflicting entries")
	expected = append(
		expected,
		"dottie: pull refused: the apply plan is unusable (apply-plan/plan_conflict); nothing was changed",
	)
	view, payloads := fixture.viewFromEntries(t, remote)

	code, _, stderr := runPullForConflictDetail(t, fixture, view, payloads)

	require.Equal(t, 3, code)
	assert.Equal(t, strings.Join(expected, "\n")+"\n", stderr)
	assertPullConflictDetailRedacted(t, fixture, stderr)
}

func TestPullWithoutAConflictPrintsNoConflictDetail(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)

	code, stdout, stderr := runPullForConflictDetail(t, fixture, view, payloads)

	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Contains(t, stdout, "apply: changes=1 unchanged=0\n")
	assert.NotContains(t, stdout, "  files  ")
}

func TestPullPlanRefusalWithoutAConflictPrintsNoConflictDetail(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.viewFromEntries(t, []model.Entry{
		{
			TargetID: "files",
			File: &model.FileEntry{
				Path:    "init.lua",
				State:   model.FilePresent,
				Kind:    model.FileRegular,
				Content: []byte(pullTestRemoteContent),
				Mode:    0o640,
			},
		},
	})

	code, _, stderr := runPullForConflictDetail(t, fixture, view, payloads)

	require.Equal(t, 3, code)
	assert.Equal(
		t,
		"dottie: pull refused: the apply plan is unusable (apply-plan/mode_unsupported); nothing was changed\n",
		stderr,
	)
}

func (fixture *pullTestFixture) acceptedFloor(t *testing.T) publicationstate.Floor {
	t.Helper()
	store := fixture.openStore(t)
	defer func() { assert.NoError(t, store.Close()) }()
	floor, present, err := store.Load(context.Background())
	require.NoError(t, err)
	require.True(t, present)
	return floor
}

func TestPullAdvancesTheAcceptedFloorAfterAConfirmedApply(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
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
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(
		t,
		stdout.String(),
		fmt.Sprintf(
			"floor: revision=%d generation=%d sequence=%d\n",
			before.Revision+1,
			before.Generation,
			before.Sequence+1,
		),
	)
	assert.NotContains(t, stdout.String(), "applied but not accepted")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision+1, accepted.Revision)
	assert.Equal(t, before.Generation, accepted.Generation)
	assert.Equal(t, before.Sequence+1, accepted.Sequence)
	packed, err := packed.Pack(payloads[before.Sequence+1])
	require.NoError(t, err)
	store := fixture.openStore(t)
	material, err := store.ReadAcceptedMaterial(context.Background(), fixture.binding, accepted)
	require.NoError(t, err)
	assert.Equal(t, packed.Payload, cliAcceptedPayload(material))
	require.NoError(t, store.Close())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Equal(t, "pull: matches\n", stdout.String())
	assert.Equal(t, accepted.Revision, fixture.acceptedFloor(t).Revision)
}

func TestPullRefusesAConfirmationWhoseObservationDigestChanged(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	token := pullTestConfirmation(t, stdout.String())

	movedView := view
	movedView.SuppliedContext = publicationstate.SuppliedContext{
		RepositoryRevision: "synthetic-pull-revision-moved", RepositoryDigest: fixture.context.RepositoryDigest,
	}
	reader = &pullTestReader{view: movedView, payloads: payloads}
	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 3, code)
	assert.Contains(t, stderr.String(), "stale or bound to a different vault")
	assert.Contains(t, stdout.String(), "apply: changes=1 unchanged=0\n")
	assert.NotContains(t, stdout.String(), "pull: applied")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(
		t,
		pullTestBaseContent,
		string(content),
		"a confirmation bound to another observation applied the plan",
	)
	assert.Equal(t, before.Revision, fixture.acceptedFloor(t).Revision)
}

func TestPullReportsAFailedAcceptAsAppliedButNotAccepted(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	token := pullTestConfirmation(t, stdout.String())

	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(fixture.paths.PublicationStateDir(), "payloads")))

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token)
	require.Equal(t, 3, code)
	assert.Contains(
		t,
		stdout.String(),
		fmt.Sprintf("pull: applied changes=1 unchanged=0 bytes=%d\n", len(pullTestRemoteContent)),
	)
	assert.Contains(t, stdout.String(), "pull: applied but not accepted (accept-material/")
	assert.Contains(t, stderr.String(), "the accepted floor is unchanged")
	assert.NotContains(t, stderr.String(), fixture.paths.Home)
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(
		t,
		pullTestRemoteContent,
		string(content),
		"the apply did not run before the accepted material was refused",
	)
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision)
	assert.Equal(t, before.RecordCID, accepted.RecordCID)
}

func seedPullActiveCandidate(
	t *testing.T,
	fixture *pullTestFixture,
) (publicationstate.SuppliedRepositoryView, map[uint64]model.Snapshot) {
	t.Helper()
	fixture.accept(t)
	view, payloads := fixture.advancedView(t, "synthetic candidate")
	terminal := view.Snapshots[len(view.Snapshots)-1]
	record, err := publication.DecodeSnapshot(terminal.Raw)
	require.NoError(t, err)
	segments := make([]publicationstate.CandidateSegment, 0, len(record.Segments))
	for _, segment := range record.Segments {
		blob := segment.Blob
		segments = append(segments, publicationstate.CandidateSegment{
			TargetID: segment.Target.ID,
			Form:     publicationstate.PayloadFormPacked,
			Blob:     &blob,
		})
	}
	packed, err := packed.Pack(payloads[record.PublicationSeq])
	require.NoError(t, err)
	candidate := publicationstate.CandidateInput{
		SnapshotKey:    terminal.Key,
		SnapshotRecord: terminal.Raw,
		HeadRecord:     view.Head,
		Segments:       segments,
		Payloads:       [][]byte{packed.Payload},
	}
	review := publicationstate.LocalReviewContext{
		SelectionDigest: [32]byte{0x01}, SelectionRevision: 1,
		ApprovalDigest: [32]byte{0x02}, ApprovalRevision: 1,
	}
	store := fixture.openStore(t)
	baseView := fixture.view()
	proposal, err := store.PrepareAttempt(context.Background(), candidate, baseView, review)
	require.NoError(t, err)
	_, err = store.CreateAttempt(
		context.Background(),
		proposal.StateToken,
		candidate,
		baseView,
		review,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	return view, payloads
}

func TestPullRefusesAnExactActiveCandidateBeforeWriting(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	view, payloads := seedPullActiveCandidate(t, fixture)
	before := fixture.acceptedFloor(t)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())
	_, err := os.Lstat(fixture.targetPath("init.lua"))
	require.ErrorIs(t, err, os.ErrNotExist)
	inspection, err := publicationstate.Inspect(
		context.Background(),
		fixture.paths.PublicationStateDir(),
		fixture.binding,
	)
	require.NoError(t, err)
	assert.Equal(t, before, inspection.Floor)
}

func TestPullConfirmationTokenBindsTheVaultThePlanTheStateAndTheObservation(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	plan := sha256.Sum256([]byte("prepared plan"))
	state := sha256.Sum256([]byte("staged state"))
	observation := sha256.Sum256([]byte("observed position"))
	token := pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{})
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding,
			sha256.Sum256([]byte("changed plan")),
			state,
			observation,
			pullApplyTargetBinding{},
		),
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding,
			plan,
			sha256.Sum256([]byte("moved state")),
			observation,
			pullApplyTargetBinding{},
		),
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding,
			plan,
			state,
			sha256.Sum256([]byte("moved observation")),
			pullApplyTargetBinding{},
		),
	)
	otherVault := binding
	otherVault.Vault = [32]byte{0x63}
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(otherVault, plan, state, observation, pullApplyTargetBinding{}),
	)
	otherAccount := binding
	otherAccount.AccountDID = "did:plc:zyxwvutsrqponmlkjihgfedc"
	otherAccount.Repository = "at://" + otherAccount.AccountDID
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(otherAccount, plan, state, observation, pullApplyTargetBinding{}),
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding, plan, state, observation, pullApplyTargetBinding{Configuration: config.Token{0x21}},
		),
		"the token does not bind the configuration it was reviewed against",
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding, plan, state, observation, pullApplyTargetBinding{SelectionRevision: 2},
		),
		"the token does not bind the selection revision",
	)
	assert.Equal(t, token, pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{}))
}

func TestPullConfirmationTokenBindsTheKeyLayout(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	plan := sha256.Sum256([]byte("prepared plan"))
	state := sha256.Sum256([]byte("staged state"))
	observation := sha256.Sum256([]byte("observed position"))
	original := pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{})
	extraBinding := binding
	extraBinding.KeyLayout = publication.KeyLayoutExtra
	extra := pullApplyConfirmationToken(extraBinding, plan, state, observation, pullApplyTargetBinding{})
	assert.NotEqual(t, original, extra, "the confirmation token does not bind the key layout")
	assert.Equal(t, original, pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{}))
}

func TestPullAcceptPositionTokenBindsTheBindingTheFloorAndTheObservedPosition(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	recordCID := []byte{0x01, 0x02, 0x03}
	observation := sha256.Sum256([]byte("observed position"))
	token := pullAcceptPositionConfirmationToken(binding, 3, true, recordCID, 7, observation, pullApplyTargetBinding{})
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 4, true, recordCID, 7, observation, pullApplyTargetBinding{}),
		"the token does not bind the floor revision",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 3, false, recordCID, 7, observation, pullApplyTargetBinding{}),
		"the token does not bind first use versus advance",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(
			binding,
			3,
			true,
			[]byte{0x01, 0x02, 0x04},
			7,
			observation,
			pullApplyTargetBinding{},
		),
		"the token does not bind the observed record",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 3, true, recordCID, 8, observation, pullApplyTargetBinding{}),
		"the token does not bind the observed sequence",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(
			binding,
			3,
			true,
			recordCID,
			7,
			sha256.Sum256([]byte("moved observation")),
			pullApplyTargetBinding{},
		),
		"the token does not bind the observation digest",
	)
	otherVault := binding
	otherVault.Vault = [32]byte{0x63}
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(otherVault, 3, true, recordCID, 7, observation, pullApplyTargetBinding{}),
		"the token does not bind the vault",
	)
	assert.Equal(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 3, true, recordCID, 7, observation, pullApplyTargetBinding{}),
	)
}

type pullTestStageRefusalError struct {
	stage  string
	reason string
}

func (refusal pullTestStageRefusalError) Error() string  { return "synthetic accept refusal" }
func (refusal pullTestStageRefusalError) Stage() string  { return refusal.stage }
func (refusal pullTestStageRefusalError) Reason() string { return refusal.reason }

func TestPullRendersAnAcceptRefusalAsAppliedButNotAccepted(t *testing.T) {
	fixture := newPullTestFixture(t)
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, &pullTestReader{}, nil)
	report := "pull: applied changes=1 unchanged=0 bytes=19\n"
	refused := pullAcceptFailure(
		command,
		"pull",
		report,
		pullTestStageRefusalError{stage: "accept-material", reason: "stale"},
	)
	var exitError urfave.ExitCoder
	require.ErrorAs(t, refused, &exitError)
	assert.Equal(t, 3, exitError.ExitCode())
	assert.Equal(t, report+"pull: applied but not accepted (accept-material/stale)\n", stdout.String())
	assert.Contains(t, exitError.Error(), "the accepted floor is unchanged")

	stdout.Reset()
	unconfirmed := pullAcceptFailure(command, "pull", report, context.Canceled)
	require.ErrorAs(t, unconfirmed, &exitError)
	assert.Equal(t, 4, exitError.ExitCode())
	assert.Equal(t, report+"pull: applied but not accepted (accept)\n", stdout.String())
	assert.Contains(t, exitError.Error(), "not confirmed")
}

func TestPullRefusesAStagingRefusalBeforeApplyingAnything(t *testing.T) {
	moved := pullAcceptStagingFailure(
		"pull",
		pullTestStageRefusalError{stage: "accept-position", reason: "revision_moved"},
	)
	var exitError urfave.ExitCoder
	require.ErrorAs(t, moved, &exitError)
	assert.Equal(t, 3, exitError.ExitCode())
	assert.Contains(t, moved.Error(), "the accepted floor changed after the apply plan was prepared")

	refused := pullAcceptStagingFailure(
		"pull",
		pullTestStageRefusalError{stage: "accept-prepare", reason: "proposal_refused"},
	)
	require.ErrorAs(t, refused, &exitError)
	assert.Equal(t, 3, exitError.ExitCode())
	assert.Contains(t, refused.Error(), "accept-prepare/proposal_refused")
	assert.Contains(t, refused.Error(), "nothing was changed")
}

func TestPullApplyConfirmationBindsTheFileSetTargetRootAndConfigurationRevisions(t *testing.T) {
	binding := pullTestFileSetBinding()
	plan := sha256.Sum256([]byte("file-set plan"))
	state := sha256.Sum256([]byte("file-set state"))
	observation := sha256.Sum256([]byte("file-set observation"))
	target := pullApplyTargetBinding{
		TargetID:          "files",
		Root:              model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		SelectionRevision: 2, ApprovalRevision: 3,
	}
	token := pullApplyConfirmationToken(binding, plan, state, observation, target)
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{}))
	changedTarget := target
	changedTarget.TargetID = "other"
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedTarget))
	changedRoot := target
	changedRoot.Root.Path = "other"
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedRoot))
	changedSelection := target
	changedSelection.SelectionRevision++
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedSelection))
	changedApproval := target
	changedApproval.ApprovalRevision++
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedApproval))
	assert.Equal(t, token, pullApplyConfirmationToken(binding, plan, state, observation, target))
}

func TestPullAdoptionTokenBindsTheRecordTheFloorAndTheAdoptedTarget(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	recordCID := []byte{0x01, 0x02, 0x03}
	adoption := &pullApplyTargetAdoption{
		ConfigToken: config.Token{0x11},
		Targets: []config.Target{{
			ID: "files", Source: model.SourceFiles, Mode: config.Review,
			Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
	}
	token := pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, adoption)
	assert.Equal(t, token, pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, adoption))

	otherFloor := pullAdoptionConfirmationToken(binding, 4, true, recordCID, 7, adoption)
	assert.NotEqual(t, token, otherFloor, "the token does not bind the floor revision")
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, false, recordCID, 7, adoption),
		"the token does not bind first use versus advance",
	)
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, []byte{0x01, 0x02, 0x04}, 7, adoption),
		"the token does not bind the observed record",
	)
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 8, adoption),
		"the token does not bind the observed sequence",
	)
	otherVault := binding
	otherVault.Vault = [32]byte{0x63}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(otherVault, 3, true, recordCID, 7, adoption),
		"the token does not bind the vault",
	)

	movedConfig := &pullApplyTargetAdoption{ConfigToken: config.Token{0x12}, Targets: adoption.Targets}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, movedConfig),
		"the token does not bind the configuration it was reviewed against",
	)
	movedRoot := &pullApplyTargetAdoption{
		ConfigToken: adoption.ConfigToken,
		Targets: []config.Target{{
			ID: "files", Source: model.SourceFiles, Mode: config.Review,
			Root: &config.Root{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
		}},
	}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, movedRoot),
		"the token does not bind the adopted root",
	)
	movedID := &pullApplyTargetAdoption{
		ConfigToken: adoption.ConfigToken,
		Targets: []config.Target{{
			ID: "other", Source: model.SourceFiles, Mode: config.Review,
			Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
	}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, movedID),
		"the token does not bind the adopted identifier",
	)
}

func TestOriginalLayoutPullTokensRemainByteIdentical(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + pullTestDID,
		Vault:      [32]byte{0x62},
	}
	plan := sha256.Sum256([]byte("prepared plan"))
	state := sha256.Sum256([]byte("staged state"))
	observation := sha256.Sum256([]byte("observed position"))
	assert.Equal(t,
		"3b3cca1b3ffab54648cc47f4667f6bc5d16411af1eecdf41a7790ecb341459ba",
		fmt.Sprintf("%x", pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{})),
	)
	assert.Equal(
		t,
		"7ecb511ca29f9e3fe8c9392ce9768797b18d98aa9b0f4d73a63842386e597337",
		fmt.Sprintf(
			"%x",
			pullAcceptPositionConfirmationToken(
				binding,
				3,
				true,
				[]byte{1, 2, 3},
				7,
				observation,
				pullApplyTargetBinding{},
			),
		),
	)
	assert.Equal(
		t,
		"ab49cff2ebf8d49a4ef482b847de5c79cc25e90b8822b0d0f705fad11726d2dd",
		fmt.Sprintf(
			"%x",
			pullAdoptionConfirmationToken(binding, 3, true, []byte{1, 2, 3}, 7, &pullApplyTargetAdoption{}),
		),
	)
	extra := binding
	extra.KeyLayout = publication.KeyLayoutExtra
	assert.NotEqual(
		t,
		pullAcceptPositionConfirmationToken(
			binding,
			3,
			true,
			[]byte{1, 2, 3},
			7,
			observation,
			pullApplyTargetBinding{},
		),
		pullAcceptPositionConfirmationToken(extra, 3, true, []byte{1, 2, 3}, 7, observation, pullApplyTargetBinding{}),
	)
	assert.NotEqual(t,
		pullAdoptionConfirmationToken(binding, 3, true, []byte{1, 2, 3}, 7, &pullApplyTargetAdoption{}),
		pullAdoptionConfirmationToken(extra, 3, true, []byte{1, 2, 3}, 7, &pullApplyTargetAdoption{}),
	)
}
