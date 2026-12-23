package service

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
)

func TestPreparePublicationPushSelectsFileSetForASoleSingleFileTarget(t *testing.T) {
	ctx := context.Background()
	fixture := singleFilePushFixture(t)

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	require.False(t, preparation.NoOp)
	assert.Equal(t, publication.PayloadFormFileSet, preparation.Form)
	assert.Equal(t, publication.PayloadFormFileSet, preparation.Proposal.Form)
	assert.Equal(t, 1, preparation.Targets)
	assert.Equal(t, 1, preparation.Entries)
	assert.Empty(t, proposalPackedBlob(preparation.Proposal).CID)
	assert.Empty(t, proposalPackedPayload(preparation.Proposal))

	record, err := publication.DecodeSnapshot(preparation.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, record.PayloadForm())
	require.Len(t, recordFileSetEntries(record), 1)
	assert.Equal(t, "init.lua", recordFileSetEntries(record)[0].Path)
	assert.Equal(t, uint32(0o600), recordFileSetEntries(record)[0].Mode)
	assert.Equal(t, uint64(len("synthetic push payload")), recordFileSetEntries(record)[0].Size)

	require.Len(t, preparation.Proposal.Candidate.Entries, 1)
	assert.Equal(t, "init.lua", preparation.Proposal.Candidate.Entries[0].Path)
	assert.Equal(t, uint32(0o600), preparation.Proposal.Candidate.Entries[0].Mode)
	assert.Equal(t, []byte("synthetic push payload"), preparation.Proposal.Candidate.Entries[0].Content)
}

func TestFileSetPublicationNoOpUsesTheSoleSingleFileEntry(t *testing.T) {
	ctx := context.Background()
	fixture := singleFilePushFixture(t)
	first := fixture.publish(t)
	require.Equal(t, publication.PayloadFormFileSet, first.Form)
	setFileSetReaderFromAccepted(t, fixture)

	unchanged, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x76, 0x01}, nil))
	require.NoError(t, err)
	assert.True(t, unchanged.NoOp)
	assert.Equal(t, publication.PayloadFormFileSet, unchanged.Form)

	require.NoError(t, os.Chmod(filepath.Join(fixture.paths.Home, "config", "init.lua"), 0o644))
	changed, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x76, 0x02}, nil))
	require.NoError(t, err)
	assert.False(t, changed.NoOp)
	assert.Equal(t, publication.PayloadFormFileSet, changed.Form)
	record, err := publication.DecodeSnapshot(changed.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, recordFileSetEntries(record), 1)
	assert.Equal(t, "init.lua", recordFileSetEntries(record)[0].Path)
	assert.Equal(t, uint32(0o644), recordFileSetEntries(record)[0].Mode)
}

func TestFileSetAcceptedMaterialProjectsTheSoleSingleFileEntry(t *testing.T) {
	ctx := context.Background()
	fixture := singleFilePushFixture(t)
	fixture.publish(t)
	floor, present, err := fixture.store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	material, err := fixture.store.ReadAcceptedMaterial(ctx, fixture.binding, floor)
	require.NoError(t, err)
	require.Len(t, acceptedEntriesOf(material), 1)
	assert.Equal(t, "init.lua", acceptedEntriesOf(material)[0].Path)

	snapshot, form, err := acceptedPublicationSnapshot(material)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, form)
	require.Len(t, snapshot.Entries, 1)
	assert.Equal(t, model.SelectionFile, snapshot.Targets[0].Root.Kind)
	assert.Equal(t, ".", snapshot.Entries[0].File.Path)
	assert.Equal(t, uint32(0o600), snapshot.Entries[0].File.Mode)
	assert.Equal(t, []byte("synthetic push payload"), snapshot.Entries[0].File.Content)
	require.NotNil(t, floorFileSet(floor))
	assert.Empty(t, floorPackedBlob(floor).CID)
}

func TestPreparePublicationPushSelectsFileSetForAnEligibleDirectory(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	require.False(t, preparation.NoOp)
	assert.Equal(t, publication.PayloadFormFileSet, preparation.Form)
	assert.Equal(t, publication.PayloadFormFileSet, preparation.Proposal.Form)
	assert.Equal(t, 1, preparation.Targets)
	assert.Equal(t, 1, preparation.Entries)
	assert.Empty(t, proposalPackedBlob(preparation.Proposal).CID)
	assert.Empty(t, proposalPackedPayload(preparation.Proposal))
	require.Len(t, preparation.Proposal.Candidate.Entries, 1)

	record, err := publication.DecodeSnapshot(preparation.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, record.PayloadForm())
	require.Len(t, recordFileSetEntries(record), 1)
	assert.Equal(t, "init.lua", recordFileSetEntries(record)[0].Path)
	assert.Equal(t, uint32(0o600), recordFileSetEntries(record)[0].Mode)
	assert.Equal(t, uint64(len("synthetic push payload")), recordFileSetEntries(record)[0].Size)

	head, err := publication.DecodeHead(preparation.Proposal.Batch.HeadRecord)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), head.PublicationSeq)
	assert.NotContains(t, string(preparation.Proposal.Batch.HeadRecord), "blobCid")
	summaries, err := publicationstate.DecodeSegmentSummaries(preparation.Record.Segments)
	require.NoError(t, err)
	require.Len(t, summaries, 1)
	assert.Equal(t, publicationstate.PayloadFormFileSet, summaries[0].Form)
	require.Len(t, summaries[0].Entries, 1)
	assert.Empty(t, summaries[0].BlobCID)
	assert.NotEqual(t, [32]byte{}, preparation.Record.PayloadsDigest)
}

func TestFileSetPublicationNoOpUsesTheExactOrderedEntrySetIncludingMode(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	fixture.publish(t)
	setFileSetReaderFromAccepted(t, fixture)

	unchanged, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x01}, nil))
	require.NoError(t, err)
	assert.True(t, unchanged.NoOp)
	assert.Equal(t, publication.PayloadFormFileSet, unchanged.Form)

	require.NoError(t, os.Chmod(filepath.Join(fixture.paths.Home, "config", "init.lua"), 0o644))
	changed, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x02}, nil))
	require.NoError(t, err)
	assert.False(t, changed.NoOp)
	assert.Equal(t, publication.PayloadFormFileSet, changed.Form)
	record, err := publication.DecodeSnapshot(changed.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, recordFileSetEntries(record), 1)
	assert.Equal(t, uint32(0o644), recordFileSetEntries(record)[0].Mode)
}

func TestPreparePublicationPushKeepsNestedFilesInTheFileSet(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, "config", "lua"), 0o755))
	require.NoError(
		t,
		os.WriteFile(filepath.Join(fixture.paths.Home, "config", "lua", "options.lua"), []byte("options"), 0o600),
	)

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, preparation.Form)
	record, err := publication.DecodeSnapshot(preparation.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, record.PayloadForm())
	require.Len(t, recordFileSetEntries(record), 2)
	assert.Equal(t, "init.lua", recordFileSetEntries(record)[0].Path)
	assert.Equal(t, "lua/options.lua", recordFileSetEntries(record)[1].Path)
	assert.Empty(t, proposalPackedPayload(preparation.Proposal))
	assert.Empty(t, proposalPackedBlob(preparation.Proposal).CID)
}

func TestPreparePublicationPushFallsBackToPackedForUnsupportedFiles(t *testing.T) {
	cases := map[string]func(t *testing.T, fixture *publicationPushFixture){
		"empty file": func(t *testing.T, fixture *publicationPushFixture) {
			require.NoError(t, os.WriteFile(filepath.Join(fixture.paths.Home, "config", "init.lua"), nil, 0o600))
		},
		"executable mode": func(t *testing.T, fixture *publicationPushFixture) {
			require.NoError(t, os.Chmod(filepath.Join(fixture.paths.Home, "config", "init.lua"), 0o755))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := newPublicationPushFixture(t)
			mutate(t, fixture)
			preparation, err := fixture.coordinator.PreparePublicationPush(
				context.Background(),
				fixture.request(fixture.publicationID, nil),
			)
			require.NoError(t, err)
			assert.Equal(t, publication.PayloadFormPacked, preparation.Form)
			assert.NotEmpty(t, proposalPackedPayload(preparation.Proposal))
		})
	}
}

func TestPreparePublicationPushFallsBackToPackedForAnUnsupportedSingleFile(t *testing.T) {
	cases := map[string]func(t *testing.T, fixture *publicationPushFixture){
		"empty file": func(t *testing.T, fixture *publicationPushFixture) {
			require.NoError(t, os.WriteFile(filepath.Join(fixture.paths.Home, "config", "init.lua"), nil, 0o600))
		},
		"executable mode": func(t *testing.T, fixture *publicationPushFixture) {
			require.NoError(t, os.Chmod(filepath.Join(fixture.paths.Home, "config", "init.lua"), 0o755))
		},
		"unrepresentable basename": func(t *testing.T, fixture *publicationPushFixture) {
			require.NoError(t, os.Rename(
				filepath.Join(fixture.paths.Home, "config", "init.lua"),
				filepath.Join(fixture.paths.Home, "config", "c:notes"),
			))
			fixture.configuration.Targets[0].Root.Path = "config/c:notes"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := singleFilePushFixture(t)
			mutate(t, fixture)
			preparation, err := fixture.coordinator.PreparePublicationPush(
				context.Background(),
				fixture.request(fixture.publicationID, nil),
			)
			require.NoError(t, err)
			assert.Equal(t, publication.PayloadFormPacked, preparation.Form)
			assert.NotEmpty(t, proposalPackedPayload(preparation.Proposal))
			record, err := publication.DecodeSnapshot(preparation.Proposal.Batch.SnapshotRecord)
			require.NoError(t, err)
			assert.Equal(t, publication.PayloadFormPacked, record.PayloadForm())
		})
	}
}

func singleFilePushFixture(t *testing.T) *publicationPushFixture {
	t.Helper()
	fixture := newPublicationPushFixture(t)
	fixture.configuration.Targets[0].Root.Path = "config/init.lua"
	fixture.configuration.Targets[0].Root.Kind = model.SelectionFile
	return fixture
}

func TestPreparePublicationPushFallsBackToPackedForADirectoryWithoutFiles(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	empty := filepath.Join(fixture.paths.Home, "config", "empty")
	require.NoError(t, os.Mkdir(empty, 0o755))

	packed, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormPacked, packed.Form)
	assert.NotEmpty(t, proposalPackedPayload(packed.Proposal))

	require.NoError(t, os.WriteFile(filepath.Join(empty, "kept.lua"), []byte("kept"), 0o600))
	fileSet, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x03}, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, fileSet.Form)
	record, err := publication.DecodeSnapshot(fileSet.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, recordFileSetEntries(record), 2)
	assert.Equal(
		t,
		[]string{"empty/kept.lua", "init.lua"},
		[]string{recordFileSetEntries(record)[0].Path, recordFileSetEntries(record)[1].Path},
	)
}

func TestPreparePublicationPushPublishesOneSegmentPerTarget(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, "other"), 0o700))
	fixture.configuration.Targets = append(fixture.configuration.Targets, config.Target{
		ID: "other", Source: model.SourceFiles, Mode: config.BackupOnly,
		Root: &config.Root{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	})

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormMixed, preparation.Form)
	assert.Equal(t, 2, preparation.Targets)

	record, err := publication.DecodeSnapshot(preparation.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 2)
	assert.Equal(t, "files", record.Segments[0].Target.ID)
	assert.Equal(t, publication.SegmentFormEntries, record.Segments[0].Form)
	require.Len(t, record.Segments[0].Entries, 1)
	assert.Equal(t, "other", record.Segments[1].Target.ID)
	assert.Equal(t, publication.SegmentFormPacked, record.Segments[1].Form)
}

func TestPreparePublicationPushFallsBackToPackedWhenTheAcceptedFileSetLosesAFile(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	require.NoError(
		t,
		os.WriteFile(filepath.Join(fixture.paths.Home, "config", "extra.lua"), []byte("extra"), 0o600),
	)
	first := fixture.publish(t)
	require.Equal(t, publication.PayloadFormFileSet, first.Form)

	require.NoError(t, os.Remove(filepath.Join(fixture.paths.Home, "config", "extra.lua")))
	second, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x03}, nil))
	require.NoError(t, err)
	assert.False(t, second.NoOp)
	assert.Equal(t, publication.PayloadFormPacked, second.Form)
	record, err := publication.DecodeSnapshot(second.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormPacked, record.PayloadForm())
}

func TestPreparePublicationPushFallsBackToPackedWhenTheLastFileSetFileIsDeleted(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	first := fixture.publish(t)
	require.Equal(t, publication.PayloadFormFileSet, first.Form)

	require.NoError(t, os.Remove(filepath.Join(fixture.paths.Home, "config", "init.lua")))
	second, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x04}, nil))
	require.NoError(t, err)
	assert.False(t, second.NoOp)
	assert.Equal(t, publication.PayloadFormPacked, second.Form)
}

func TestPreparePublicationPushKeepsTheAcceptedBaseOnItsOwnTarget(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	fixture.publish(t)
	setFileSetReaderFromAccepted(t, fixture)
	require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, "other"), 0o700))
	fixture.configuration.Targets = append(fixture.configuration.Targets, config.Target{
		ID: "other", Source: model.SourceFiles, Mode: config.BackupOnly,
		Root: &config.Root{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	})

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x05}, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormMixed, preparation.Form)

	record, err := publication.DecodeSnapshot(preparation.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 2)
	assert.Equal(t, "files", record.Segments[0].Target.ID)
	assert.Equal(t, publication.SegmentFormEntries, record.Segments[0].Form)
	require.Len(t, record.Segments[0].Entries, 1)
	assert.Equal(t, "init.lua", record.Segments[0].Entries[0].Path)
	assert.Equal(t, "other", record.Segments[1].Target.ID)
	assert.Equal(t, publication.SegmentFormPacked, record.Segments[1].Form)
}

func TestFileSetPublicationRecordJSONCarriesNoContent(t *testing.T) {
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(
		context.Background(),
		fixture.request(fixture.publicationID, nil),
	)
	require.NoError(t, err)
	encoded, err := publication.RecordToJSON(preparation.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	assert.Contains(t, string(encoded), `"path":"init.lua"`)
	assert.Contains(t, string(encoded), `"mode":384`)
	assert.Contains(t, string(encoded), `"size":22`)
	assert.NotContains(t, string(encoded), "synthetic push payload")
	assert.NotContains(t, string(encoded), publication.SnapshotBlobMIMEType)
}

func TestFileSetAcceptedMaterialRoundTripThroughProjection(t *testing.T) {
	fixture := newPublicationPushFixture(t)
	fixture.publish(t)
	floor, present, err := fixture.store.Load(context.Background())
	require.NoError(t, err)
	require.True(t, present)
	material, err := fixture.store.ReadAcceptedMaterial(context.Background(), fixture.binding, floor)
	require.NoError(t, err)
	snapshot, form, err := acceptedPublicationSnapshot(material)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, form)
	require.Len(t, snapshot.Entries, 1)
	assert.Equal(t, "init.lua", snapshot.Entries[0].File.Path)
	assert.Equal(t, []byte("synthetic push payload"), snapshot.Entries[0].File.Content)
	require.NotNil(t, floorFileSet(floor))
	assert.Empty(t, floorPackedBlob(floor).CID)
}

func TestFileSetProjectionSynthesizesParentDirectoriesAt0755(t *testing.T) {
	portable := model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
	snapshot, err := fileSetProjection(portable, []publication.PayloadEntry{{
		Path: "lua/config/options.lua", Mode: 0o644, Size: 7, Content: []byte("options"),
	}})
	require.NoError(t, err)
	require.Len(t, snapshot.Entries, 3)
	byPath := map[string]model.FileEntry{}
	for _, entry := range snapshot.Entries {
		byPath[entry.File.Path] = *entry.File
	}
	assert.Equal(t, model.FileDirectory, byPath["lua"].Kind)
	assert.Equal(t, uint32(0o755), byPath["lua"].Mode)
	assert.Equal(t, model.FileDirectory, byPath["lua/config"].Kind)
	assert.Equal(t, model.FileRegular, byPath["lua/config/options.lua"].Kind)
}

func TestFileSetProjectionMapsASingleFileEntryToTheRootEntry(t *testing.T) {
	portable := model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config/init.lua", Kind: model.SelectionFile},
	}
	snapshot, err := fileSetProjection(portable, []publication.PayloadEntry{{
		Path: "init.lua", Mode: 0o600, Size: 4, Content: []byte("init"),
	}})
	require.NoError(t, err)
	require.Len(t, snapshot.Entries, 1)
	assert.Equal(t, model.SelectionFile, snapshot.Targets[0].Root.Kind)
	assert.Equal(t, ".", snapshot.Entries[0].File.Path)
	assert.Equal(t, model.FileRegular, snapshot.Entries[0].File.Kind)
	assert.Equal(t, model.FilePresent, snapshot.Entries[0].File.State)
	assert.Equal(t, uint32(0o600), snapshot.Entries[0].File.Mode)
	assert.Equal(t, []byte("init"), snapshot.Entries[0].File.Content)

	_, err = fileSetProjection(portable, []publication.PayloadEntry{
		{Path: "init.lua", Mode: 0o600, Size: 4, Content: []byte("init")},
		{Path: "other.lua", Mode: 0o600, Size: 5, Content: []byte("other")},
	})
	require.ErrorIs(t, err, publication.ErrInvalidRecord)

	_, err = fileSetProjection(portable, []publication.PayloadEntry{{
		Path: ".", Mode: 0o600, Size: 4, Content: []byte("init"),
	}})
	require.ErrorIs(t, err, publication.ErrInvalidRecord)
}

func TestFileSetPublicationTargetAcceptsBothFilesSelectionKinds(t *testing.T) {
	configuration := config.Config{
		Version: config.Version,
		Targets: []config.Target{{
			ID: "files", Source: model.SourceFiles,
			Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
	}
	_, portable, err := fileSetPublicationTarget(configuration)
	require.NoError(t, err)
	assert.Equal(t, model.SelectionDirectory, portable.Root.Kind)

	configuration.Targets[0].Root = &config.Root{
		Base: model.RootHome, Path: "config/init.lua", Kind: model.SelectionFile,
	}
	_, portable, err = fileSetPublicationTarget(configuration)
	require.NoError(t, err)
	assert.Equal(t, model.SelectionFile, portable.Root.Kind)
	assert.Equal(t, "config/init.lua", portable.Root.Path)

	configuration.Targets[0].Root.Kind = ""
	_, _, err = fileSetPublicationTarget(configuration)
	require.ErrorIs(t, err, ErrFileSetTarget)
}

func setFileSetReaderFromAccepted(t *testing.T, fixture *publicationPushFixture) {
	t.Helper()
	floor, present, err := fixture.store.Load(context.Background())
	require.NoError(t, err)
	require.True(t, present)
	material, err := fixture.store.ReadAcceptedMaterial(context.Background(), fixture.binding, floor)
	require.NoError(t, err)
	entries := make([]publication.PayloadEntry, 0, len(acceptedEntriesOf(material)))
	for _, entry := range acceptedEntriesOf(material) {
		entries = append(entries, publication.PayloadEntry{
			Path: entry.Path, Mode: entry.Mode, Size: uint64(len(entry.Content)), Content: entry.Content,
		})
	}
	snapshot, form, err := acceptedPublicationSnapshot(material)
	require.NoError(t, err)
	fixture.reader.setPayload(publication.Payload{Form: form, Snapshot: snapshot, Entries: entries})
}

func TestFileSetUploadFailureIsAbandonedByTheConfirmationWrapper(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	require.NoError(
		t,
		os.WriteFile(filepath.Join(fixture.paths.Home, "config", "extra.lua"), []byte("extra"), 0o600),
	)
	fixture.transport.uploadFailAt = 2

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	require.Equal(t, publication.PayloadFormFileSet, preparation.Form)
	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.Error(t, err)
	assert.Equal(t, 2, fixture.transport.uploadCount())

	_, active, err := fixture.store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, active, "an upload-started file-set attempt was left active")
	_, present, err := fixture.store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present, "a failed file-set upload advanced the accepted floor")
	_, retained := fixture.records.has(fixture.publicationID)
	assert.False(t, retained, "a failed file-set upload retained its proposal")

	retry, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x06}, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, retry.Form)
}

func TestFileSetAmbiguousSubmissionStaysUnresolvedThroughConfirmation(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	fixture.transport.commitThenFail = true

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.Error(t, err)
	active, present, err := fixture.store.ActiveAttempt(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, publicationstate.AttemptMayHaveSubmitted, active.Lifecycle)
	_, retained := fixture.records.has(fixture.publicationID)
	assert.True(t, retained, "an ambiguous file-set submission deleted its proposal")

	_, err = fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x07}, nil))
	require.ErrorIs(t, err, ErrPublicationProposalActive)
	assert.Equal(t, 1, fixture.transport.uploadCount(), "a retry uploaded after an ambiguous submission")
}

func TestFileSetPublicationNoOpComparesTheWholeSegmentTarget(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	fixture.publish(t)
	setFileSetReaderFromAccepted(t, fixture)

	unchanged, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x76, 0x11}, nil))
	require.NoError(t, err)
	require.True(t, unchanged.NoOp)

	floor, present, err := fixture.store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)

	require.NoError(t, os.Rename(
		filepath.Join(fixture.paths.Home, "config"),
		filepath.Join(fixture.paths.Home, "renamed"),
	))
	fixture.configuration.Targets[0].Root.Path = "renamed"
	_, err = fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x76, 0x12}, nil))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPublicationRebind)
	assert.Contains(t, err.Error(), "home:config")
	assert.Contains(t, err.Error(), "home:renamed")

	after, present, err := fixture.store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, floor.RecordCID, after.RecordCID, "a refused rebind published a record")
	assert.Equal(t, floor.Revision, after.Revision)
}

func TestPreparePublicationPushAcceptsATargetTheAcceptedPositionDoesNotName(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	fixture.publish(t)
	setFileSetReaderFromAccepted(t, fixture)
	require.NoError(t, os.MkdirAll(filepath.Join(fixture.paths.Home, "extra"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(fixture.paths.Home, "extra", "kept.conf"), []byte("kept"), 0o600))
	fixture.configuration.Targets = append(fixture.configuration.Targets, config.Target{
		ID: "extra", Source: model.SourceFiles, Mode: config.Review,
		Root: &config.Root{Base: model.RootHome, Path: "extra", Kind: model.SelectionDirectory},
	})

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x76, 0x13}, nil))
	require.NoError(t, err)
	record, err := publication.DecodeSnapshot(preparation.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 2)
	assert.Equal(t, "extra", record.Segments[0].Target.ID)
	assert.Equal(t, "files", record.Segments[1].Target.ID)
}

func TestPreparePublicationPushFallsBackToPackedForACarriedDirectoryMode(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	nested := filepath.Join(fixture.paths.Home, "config", "nested")
	require.NoError(t, os.Mkdir(nested, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(nested, "app.conf"), []byte("synthetic nested"), 0o600))

	packed, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormPacked, packed.Form)

	require.NoError(t, os.Chmod(nested, 0o755))
	fileSet, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x12}, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, fileSet.Form)
	record, err := publication.DecodeSnapshot(fileSet.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, recordFileSetEntries(record), 2)
	assert.Equal(t, "init.lua", recordFileSetEntries(record)[0].Path)
	assert.Equal(t, "nested/app.conf", recordFileSetEntries(record)[1].Path)
}

func TestPreparePublicationPushKeepsDeletionScopedToItsTarget(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, "other"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(fixture.paths.Home, "other", "kept.conf"), []byte("kept"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(fixture.paths.Home, "config", "extra.lua"), []byte("extra"), 0o600))
	fixture.configuration.Targets = append(fixture.configuration.Targets, config.Target{
		ID: "other", Source: model.SourceFiles, Mode: config.Review,
		Root: &config.Root{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	})

	first := fixture.publish(t)
	require.Equal(t, publication.PayloadFormMixed, first.Form)
	setFileSetReaderFromAccepted(t, fixture)

	require.NoError(t, os.Remove(filepath.Join(fixture.paths.Home, "config", "extra.lua")))
	second, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x21}, nil))
	require.NoError(t, err)
	assert.False(t, second.NoOp)
	record, err := publication.DecodeSnapshot(second.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 2)
	assert.Equal(t, "files", record.Segments[0].Target.ID)
	assert.Equal(t, publication.SegmentFormPacked, record.Segments[0].Form, "a deletion did not keep its target packed")
	assert.Equal(t, "other", record.Segments[1].Target.ID)
	assert.Equal(t, publication.SegmentFormEntries, record.Segments[1].Form, "a deletion demoted a sibling target")
}

func TestPreparePublicationPushPacksADeletionAgainstAPackedAcceptance(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	for _, name := range []string{"second.conf", "third.conf"} {
		require.NoError(
			t,
			os.WriteFile(filepath.Join(fixture.paths.Home, "config", name), []byte("synthetic "+name), 0o600),
		)
	}
	first := fixture.publish(t)
	require.Equal(t, publication.PayloadFormFileSet, first.Form)
	setFileSetReaderFromAccepted(t, fixture)

	require.NoError(t, os.Remove(filepath.Join(fixture.paths.Home, "config", "third.conf")))
	secondRequest := fixture.request([16]byte{0x77, 0x01}, nil)
	second, err := fixture.coordinator.PreparePublicationPush(ctx, secondRequest)
	require.NoError(t, err)
	require.Equal(t, publication.PayloadFormPacked, second.Form, "a deletion against an entries base was not packed")
	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx, secondRequest, second, second.Proposal.Confirmation,
	)
	require.NoError(t, err)
	floor, present, err := fixture.store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Len(t, floor.Segments, 1)
	require.Equal(t, publicationstate.PayloadFormPacked, floor.Segments[0].Form,
		"the packed successor was not the accepted position")
	setFileSetReaderFromAccepted(t, fixture)

	require.NoError(t, os.Remove(filepath.Join(fixture.paths.Home, "config", "second.conf")))
	third, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x77, 0x02}, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormPacked, third.Form,
		"a deletion against a packed accepted position left the target eligible for the entries form")
}

func TestPreparePublicationPushDoesNotPackADeletionWithoutAnAcceptedPosition(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	for _, name := range []string{"second.conf", "third.conf"} {
		require.NoError(
			t,
			os.WriteFile(filepath.Join(fixture.paths.Home, "config", name), []byte("synthetic "+name), 0o600),
		)
	}
	require.NoError(t, os.Remove(filepath.Join(fixture.paths.Home, "config", "third.conf")))

	preparation, err := fixture.coordinator.PreparePublicationPush(
		ctx,
		fixture.request([16]byte{0x77, 0x03}, nil),
	)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, preparation.Form,
		"a first publication has no accepted position to delete from")
}

func newPackedDeletionReceiver(
	t *testing.T,
	localContent []byte,
) (PublicationApplyRequest, string) {
	t.Helper()
	ctx := context.Background()
	source := newPublicationPushFixture(t)
	second := []byte("synthetic second payload")
	require.NoError(t, os.WriteFile(filepath.Join(source.paths.Home, "config", "second.conf"), second, 0o600))
	first := source.publish(t)
	require.Equal(t, publication.PayloadFormFileSet, first.Form)
	setFileSetReaderFromAccepted(t, source)
	require.NoError(t, os.Remove(filepath.Join(source.paths.Home, "config", "second.conf")))
	successor, err := source.coordinator.PreparePublicationPush(ctx, source.request([16]byte{0x78, 0x01}, nil))
	require.NoError(t, err)
	require.Equal(t, publication.PayloadFormPacked, successor.Form,
		"the deletion was not published packed against a packed acceptance")
	floor, present, err := source.store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	acceptedMaterial, err := source.store.ReadAcceptedMaterial(ctx, source.binding, floor)
	require.NoError(t, err)
	base, _, err := acceptedPublicationSnapshot(acceptedMaterial)
	require.NoError(t, err)
	require.Len(t, base.Entries, 2)
	record, err := publication.DecodeSnapshot(successor.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 1)
	remote, err := publication.DecodeSegmentPayload(proposalPackedPayload(successor.Proposal), record.Segments[0])
	require.NoError(t, err)

	target := newPublicationApplyFixture(t)
	root := filepath.Join(target.paths.Home, "config")
	require.NoError(t, os.Mkdir(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "second.conf"), localContent, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "init.lua"), []byte("synthetic push payload"), 0o600))
	applyTarget := config.Target{
		ID: "files", Source: model.SourceFiles,
		Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
	target.configuration = config.Config{Version: config.Version, Targets: []config.Target{applyTarget}}
	return PublicationApplyRequest{
		Journal: target.journal, Vault: target.vault, FloorRevision: target.floor,
		Configuration: target.configuration, BaseSnapshot: base, RemoteSnapshot: remote,
		Roots: map[string]string{"files": root}, Local: target.local,
	}, root
}

func TestPackedDeletionFromAnotherMachineRemovesTheLocalFile(t *testing.T) {
	second := []byte("synthetic second payload")
	request, root := newPackedDeletionReceiver(t, second)
	plan, err := PlanPublicationApply(context.Background(), request)
	require.NoError(t, err)
	deletes := 0
	for _, entry := range plan.Entries {
		if entry.Operation == PublicationApplyDelete {
			deletes++
		}
	}
	require.Equal(t, 1, deletes, "a packed deletion did not plan a local delete")

	report, err := ApplyPublication(context.Background(), request)
	require.NoError(t, err)
	assert.Equal(t, 1, report.Applied)
	_, statErr := os.Lstat(filepath.Join(root, "second.conf"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "the deleted file survived the apply")
	kept, err := os.ReadFile(filepath.Join(root, "init.lua"))
	require.NoError(t, err)
	assert.Equal(t, "synthetic push payload", string(kept))
}

func TestPackedDeletionFromAnotherMachineRefusesADivergentLocalEdit(t *testing.T) {
	request, root := newPackedDeletionReceiver(t, []byte("edited on the second machine"))
	_, err := PlanPublicationApply(context.Background(), request)
	requirePublicationApplyRefusal(t, err, "apply-plan", "plan_conflict")

	content, readErr := os.ReadFile(filepath.Join(root, "second.conf"))
	require.NoError(t, readErr)
	assert.Equal(t, "edited on the second machine", string(content), "a refused plan mutated the file")
}

func TestPreparePublicationPushReturnsASingleFileTargetToTheEntriesForm(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	path := filepath.Join(fixture.paths.Home, "config", "init.lua")
	require.NoError(t, os.Chmod(path, 0o755))
	fixture.configuration.Targets[0].Root = &config.Root{
		Base: model.RootHome, Path: "config/init.lua", Kind: model.SelectionFile,
	}

	packed := fixture.publish(t)
	require.Equal(t, publication.PayloadFormPacked, packed.Form, "an unusual mode did not pack the target")
	floor, present, err := fixture.store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, publicationstate.PayloadFormPacked, floor.Segments[0].Form)
	setFileSetReaderFromAccepted(t, fixture)

	require.NoError(t, os.Chmod(path, 0o600))
	eligible, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x79, 0x01}, nil))
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormFileSet, eligible.Form,
		"a single-file target compared the packed path dot against its basename and stayed packed")
	record, err := publication.DecodeSnapshot(eligible.Proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 1)
	require.Len(t, record.Segments[0].Entries, 1)
	assert.Equal(t, "init.lua", record.Segments[0].Entries[0].Path)
}

const publicationReaderBlobEndpoint = "com.atproto.sync.getBlob"

type publicationReaderTransport struct {
	*atprotoMaterialRepository

	doCalls     int
	streams     int
	blobStreams int
}

func newPublicationReaderTransport(repository *atprotoMaterialRepository) *publicationReaderTransport {
	return &publicationReaderTransport{atprotoMaterialRepository: repository}
}

func (transport *publicationReaderTransport) Do(
	ctx context.Context,
	method, endpoint string,
	query url.Values,
	body []byte,
	contentType string,
) (int, []byte, error) {
	transport.doCalls++
	return transport.atprotoMaterialRepository.Do(ctx, method, endpoint, query, body, contentType)
}

func (transport *publicationReaderTransport) OpenStream(
	ctx context.Context,
	endpoint string,
	query url.Values,
) (int, io.ReadCloser, error) {
	transport.streams++
	if endpoint != publicationReaderBlobEndpoint {
		return transport.atprotoMaterialRepository.OpenStream(ctx, endpoint, query)
	}
	transport.blobStreams++
	identifier, err := cid.Parse(query.Get("cid"))
	if err != nil {
		// A malformed CID is served like a missing blob: a 404 response, not a transport failure.
		return publicationReaderBlobNotFound()
	}
	blob := transport.blob(identifier.Bytes())
	if blob == nil {
		return publicationReaderBlobNotFound()
	}
	return 200, io.NopCloser(bytes.NewReader(blob)), nil
}

func publicationReaderBlobNotFound() (int, io.ReadCloser, error) {
	return 404, io.NopCloser(strings.NewReader(`{"error":"NotFound"}`)), nil
}

func (transport *publicationReaderTransport) storeBlob(t *testing.T, payload []byte) []byte {
	t.Helper()
	blob, err := atprototest.BuildBlob(payload)
	require.NoError(t, err)
	transport.mu.Lock()
	transport.blobs[blob.CID.String()] = bytes.Clone(payload)
	transport.mu.Unlock()
	return blob.CID.Bytes()
}

type publicationReaderFixture struct {
	binding    publicationstate.Binding
	repository *atprotoMaterialRepository
	transport  *publicationReaderTransport
	adapter    *ATProtoMaterialTransport
	session    *atproto.Session
	reader     *PublicationReader
}

func newPublicationReaderFixture(t *testing.T, repository *atprotoMaterialRepository) *publicationReaderFixture {
	t.Helper()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	transport := newPublicationReaderTransport(repository)
	adapter, err := NewATProtoMaterialTransport(ATProtoMaterialConfig{
		Binding: binding, DID: atprotoMaterialDID, Reader: repository.reader(),
		Transport: transport, BlobUploadLimit: atprotoMaterialUploadCap,
	})
	require.NoError(t, err)
	fixture := &publicationReaderFixture{
		binding: binding, repository: repository, transport: transport, adapter: adapter,
		session: &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()},
	}
	fixture.reader = fixture.readerWith(t, binding, atprotoMaterialDID, fixture.session, adapter)
	return fixture
}

func (fixture *publicationReaderFixture) readerWith(
	t *testing.T,
	binding publicationstate.Binding,
	did string,
	session *atproto.Session,
	adapter *ATProtoMaterialTransport,
) *PublicationReader {
	t.Helper()
	reader, err := NewPublicationReader(PublicationReaderConfig{
		Binding: binding, DID: did, Session: session, Adapter: adapter,
		Blobs: atproto.BlobReader{Transport: fixture.transport, Budgets: atproto.DefaultBudgets()},
	})
	require.NoError(t, err)
	return reader
}

func (fixture *publicationReaderFixture) legacyScopeSession() *atproto.Session {
	scopes := make([]string, 0, len(atproto.VaultScopes()))
	for _, scope := range atproto.VaultScopes() {
		if scope == "repo:"+publication.HeadNSID || scope == "repo:"+publication.SnapshotNSID {
			continue
		}
		scopes = append(scopes, scope)
	}
	return &atproto.Session{DID: atprotoMaterialDID, Scopes: scopes}
}

func (fixture *publicationReaderFixture) requireNoTransportUse(t *testing.T) {
	t.Helper()
	assert.Equal(t, 0, fixture.transport.doCalls)
	assert.Equal(t, 0, fixture.transport.streams)
	assert.Equal(t, 0, fixture.transport.blobStreams)
}

func (fixture *publicationReaderFixture) records(
	t *testing.T,
	payload []byte,
	declaredSize uint64,
) map[atproto.RecordKey][]byte {
	t.Helper()
	blobCID, err := publication.RawPayloadCID(payload)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	snapshotRecord, err := publication.EncodeSnapshot(publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          fixture.binding.Vault,
		PublicationID:  [16]byte{0x62, 0x01},
		PublicationSeq: 0,
		Segments: []publication.SnapshotSegment{{
			Target: fileSetServiceTargets()[0], Form: publication.SegmentFormPacked,
			Blob: publication.BlobReference{
				CID:      blobCID,
				Size:     declaredSize,
				MIMEType: publication.SnapshotBlobMIMEType,
			},
		}},
	})
	require.NoError(t, err)
	snapshotCID, err := publication.RecordCID(snapshotRecord)
	require.NoError(t, err)
	headRecord, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault, PublicationSeq: 0,
		SnapshotCID: snapshotCID,
	})
	require.NoError(t, err)
	return map[atproto.RecordKey][]byte{
		{Collection: publication.SnapshotNSID, RKey: key}:         snapshotRecord,
		{Collection: publication.HeadNSID, RKey: materialHeadKey}: headRecord,
	}
}

func TestPublicationReaderReturnsTheAdapterViewAndAcceptedPayload(t *testing.T) {
	ctx := context.Background()
	publisher := newATProtoMaterialFixture(t)
	proposal, _ := publisher.publish(t)
	fixture := newPublicationReaderFixture(t, publisher.repository)

	view, err := fixture.reader.ReadView(ctx)
	require.NoError(t, err)
	assert.Equal(t, fixture.binding, view.Origin)
	assert.Equal(t, publicationstate.ViewScopeWholeRepository, view.Scope)
	require.Len(t, view.Snapshots, 1)
	assert.Equal(t, proposal.Batch.SnapshotRecord, view.Snapshots[0].Raw)
	assert.Equal(t, proposal.Batch.HeadRecord, view.Head)

	accepted, err := fixture.reader.ReadAcceptedPayload(ctx)
	require.NoError(t, err)
	assert.Equal(t, view.Head, accepted.View.Head)
	assert.Equal(t, view.Snapshots, accepted.View.Snapshots)
	assert.Equal(t, publication.PayloadFormPacked, accepted.Payload.Form)
	assert.Equal(t, publisher.snapshot, accepted.Payload.Snapshot)
	assert.Empty(t, accepted.Payload.Entries)
	assert.Equal(t, 1, fixture.transport.blobStreams)
}

func TestPublicationReaderRefusesForeignIdentityBeforeAnyRead(t *testing.T) {
	ctx := context.Background()
	foreignBinding := atprotoMaterialBinding(atprotoMaterialOtherDID)
	foreignVault := atprotoMaterialBinding(atprotoMaterialDID)
	foreignVault.Vault = [32]byte{0x81, 0x82, 0x83}

	cases := []struct {
		name    string
		binding publicationstate.Binding
		did     string
		session *atproto.Session
	}{
		{
			name:    "configured-did-foreign",
			binding: foreignBinding,
			did:     atprotoMaterialOtherDID,
			session: &atproto.Session{DID: atprotoMaterialOtherDID, Scopes: atproto.VaultScopes()},
		},
		{
			name:    "configured-vault-foreign",
			binding: foreignVault,
			did:     atprotoMaterialDID,
			session: &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()},
		},
		{
			name:    "session-for-foreign-did",
			binding: atprotoMaterialBinding(atprotoMaterialDID),
			did:     atprotoMaterialDID,
			session: &atproto.Session{DID: atprotoMaterialOtherDID, Scopes: atproto.VaultScopes()},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
			reader := fixture.readerWith(t, testCase.binding, testCase.did, testCase.session, fixture.adapter)

			view, err := reader.ReadView(ctx)
			require.ErrorIs(t, err, ErrPublicationReaderIdentity)
			assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)
			_, err = reader.ReadAcceptedPayload(ctx)
			require.ErrorIs(t, err, ErrPublicationReaderIdentity)
			fixture.requireNoTransportUse(t)
		})
	}

	t.Run("nil-adapter", func(t *testing.T) {
		_, err := NewPublicationReader(
			PublicationReaderConfig{DID: atprotoMaterialDID, Session: &atproto.Session{DID: atprotoMaterialDID}},
		)
		require.ErrorIs(t, err, ErrPublicationReaderInput)
	})
}

func TestPublicationReaderRefusesLegacyScopeSessionBeforeAnyRead(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
	reader := fixture.readerWith(t, fixture.binding, atprotoMaterialDID, fixture.legacyScopeSession(), fixture.adapter)

	view, err := reader.ReadView(ctx)
	require.ErrorIs(t, err, atproto.ErrInsufficientPublicationScope)
	var refusal *atproto.PublicationScopeError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, atproto.PublicationScopes(), refusal.Missing)
	assert.Contains(t, err.Error(), "sign in again")
	assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)

	_, err = reader.ReadAcceptedPayload(ctx)
	require.ErrorIs(t, err, atproto.ErrInsufficientPublicationScope)
	fixture.requireNoTransportUse(t)
}

func TestPublicationReaderPropagatesAdapterViewRefusals(t *testing.T) {
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	snapshotKey := func(t *testing.T, sequence uint64) atproto.RecordKey {
		t.Helper()
		key, err := publication.SequenceKey(sequence)
		require.NoError(t, err)
		return atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: key}
	}
	cases := []struct {
		name     string
		reason   string
		want     error
		records  func(t *testing.T) map[atproto.RecordKey][]byte
		readers  func(t *testing.T, repository *atprotoMaterialRepository) atproto.RevisionReader
		serveCar func(t *testing.T, repository *atprotoMaterialRepository) []byte
	}{
		{
			name: "foreign-signing-key", reason: "revision", want: atproto.ErrSignature,
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				return atprotoMaterialGenesisRecords(t, binding)
			},
			readers: func(t *testing.T, repository *atprotoMaterialRepository) atproto.RevisionReader {
				foreign := newATProtoMaterialRepository(t, atprotoMaterialDID)
				return atproto.RevisionReader{
					Transport: repository, DIDDocumentID: atprotoMaterialDID,
					VerificationMethods: foreign.verificationMethods(),
				}
			},
		},
		{
			name: "tampered-car", reason: "revision", want: atproto.ErrUntrustedCar,
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				return atprotoMaterialGenesisRecords(t, binding)
			},
			serveCar: func(t *testing.T, repository *atprotoMaterialRepository) []byte {
				genesis := atprotoMaterialGenesisRecords(t, binding)
				committed, err := publication.RecordCID(genesis[snapshotKey(t, 0)])
				require.NoError(t, err)
				identifier, err := cid.Cast(committed)
				require.NoError(t, err)
				substitute := materialTestCandidate(
					t,
					binding,
					[16]byte{0x62, 0x11},
					0,
					nil,
					[]byte("synthetic substitute payload"),
				)
				return atprotoMaterialTamperSnapshot(t, repository.car(), identifier, substitute.SnapshotRecord)
			},
		},
		{
			name: "broken-chain", reason: "chain",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				first, _ := atprotoMaterialRecords(t, binding, [16]byte{0x62, 0x12}, 0, nil)
				firstCID, err := publication.RecordCID(first)
				require.NoError(t, err)
				third, head := atprotoMaterialRecords(t, binding, [16]byte{0x62, 0x13}, 2, firstCID)
				return map[atproto.RecordKey][]byte{
					snapshotKey(t, 0): first,
					snapshotKey(t, 2): third,
					{Collection: publication.HeadNSID, RKey: materialHeadKey}: head,
				}
			},
		},
		{
			name: "foreign-vault", reason: "vault",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				foreign := binding
				foreign.Vault = [32]byte{0x83, 0x84, 0x85}
				return atprotoMaterialGenesisRecords(t, foreign)
			},
		},
		{
			name: "legacy-record", reason: "legacy_profile",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				records := atprotoMaterialGenesisRecords(t, binding)
				legacy, err := atprototest.BuildRecord(
					atproto.VaultSnapshotNSID,
					"self",
					map[string]any{"schemaVersion": int64(1)},
				)
				require.NoError(t, err)
				records[atproto.RecordKey{Collection: atproto.VaultSnapshotNSID, RKey: "self"}] = legacy.Data
				return records
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, testCase.records(t))
			fixture := newPublicationReaderFixture(t, repository)
			adapter := fixture.adapter
			if testCase.readers != nil {
				adapter = newATProtoMaterialAdapter(t, fixture, testCase.readers(t, repository))
			}
			if testCase.serveCar != nil {
				repository.serveCar(t, testCase.serveCar(t, repository))
			}
			reader := fixture.readerWith(t, binding, atprotoMaterialDID, fixture.session, adapter)

			accepted, err := reader.ReadAcceptedPayload(context.Background())
			requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, testCase.reason)
			require.ErrorIs(t, err, ErrATProtoMaterialView)
			if testCase.want != nil {
				require.ErrorIs(t, err, testCase.want)
			}
			assert.Equal(t, AcceptedPublication{}, accepted)
			assert.Equal(t, 0, fixture.transport.blobStreams)
		})
	}
}

func newATProtoMaterialAdapter(
	t *testing.T,
	fixture *publicationReaderFixture,
	reader atproto.RevisionReader,
) *ATProtoMaterialTransport {
	t.Helper()
	adapter, err := NewATProtoMaterialTransport(ATProtoMaterialConfig{
		Binding: fixture.binding, DID: atprotoMaterialDID, Reader: reader,
		Transport: fixture.transport, BlobUploadLimit: atprotoMaterialUploadCap,
	})
	require.NoError(t, err)
	return adapter
}

func TestPublicationReaderRefusesPayloadAtTheRejectingLayer(t *testing.T) {
	ctx := context.Background()

	t.Run("wrong-cid", func(t *testing.T) {
		publisher := newATProtoMaterialFixture(t)
		proposal, _ := publisher.publish(t)
		fixture := newPublicationReaderFixture(t, publisher.repository)
		record, err := publication.DecodeSnapshot(proposal.Batch.SnapshotRecord)
		require.NoError(t, err)
		blob := record.BlobReference()
		require.NotEmpty(t, blob.CID)
		identifier, err := cid.Cast(blob.CID)
		require.NoError(t, err)
		fixture.transport.mu.Lock()
		fixture.transport.blobs[identifier.String()] = bytes.Repeat([]byte{0x5a}, int(blob.Size))
		fixture.transport.mu.Unlock()

		_, err = fixture.reader.ReadAcceptedPayload(ctx)
		require.ErrorIs(t, err, ErrPublicationReaderAccepted)
		require.ErrorIs(t, err, atproto.ErrReadBlobCIDMismatch)
	})

	t.Run("wrong-size", func(t *testing.T) {
		fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
		packed := materialTestPackedPayload(t)
		fixture.transport.storeBlob(t, packed)
		fixture.repository.setRecords(t, fixture.records(t, packed, uint64(len(packed)-1)))

		_, err := fixture.reader.ReadAcceptedPayload(ctx)
		require.ErrorIs(t, err, ErrPublicationReaderAccepted)
		require.ErrorIs(t, err, atproto.ErrReadBlobSizeMismatch)
	})

	t.Run("malformed-ustar", func(t *testing.T) {
		fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
		malformed := publicationReaderMalformedPayload(t)
		fixture.transport.storeBlob(t, malformed)
		fixture.repository.setRecords(t, fixture.records(t, malformed, uint64(len(malformed))))

		_, err := fixture.reader.ReadAcceptedPayload(ctx)
		require.ErrorIs(t, err, ErrPublicationReaderAccepted)
		require.ErrorIs(t, err, packed.ErrInvalidPayload)
		require.NotErrorIs(t, err, publication.ErrPayload)
		require.NotErrorIs(t, err, atproto.ErrReadBlobCIDMismatch)
		var payloadError *packed.PayloadError
		require.ErrorAs(t, err, &payloadError)
		assert.Equal(t, "validate", payloadError.Stage)
	})

	t.Run("empty-repository", func(t *testing.T) {
		fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
		view, err := fixture.reader.ReadView(ctx)
		require.NoError(t, err)
		assert.Empty(t, view.Snapshots)
		_, err = fixture.reader.ReadAcceptedPayload(ctx)
		require.ErrorIs(t, err, ErrPublicationReaderAccepted)
		require.ErrorIs(t, err, atproto.ErrReadRecordMissing)
		assert.Equal(t, 0, fixture.transport.blobStreams)
	})
}

func materialTestPackedPayload(t *testing.T) []byte {
	t.Helper()
	packed, err := packed.Pack(materialTestSnapshot("synthetic accepted payload"))
	require.NoError(t, err)
	return packed.Payload
}

func publicationReaderMalformedPayload(t *testing.T) []byte {
	t.Helper()
	payload := materialTestPackedPayload(t)
	input := bytes.NewReader(payload)
	archive := tar.NewReader(input)
	header, err := archive.Next()
	require.NoError(t, err)
	require.NotNil(t, header)
	_, err = io.Copy(io.Discard, archive)
	require.NoError(t, err)
	fileSetEnd := len(payload) - input.Len()
	require.Greater(t, fileSetEnd, 512)
	require.Less(t, fileSetEnd, len(payload))
	malformed := bytes.Clone(payload[:fileSetEnd])
	_, unpackErr := packed.UnpackPayload(malformed)
	require.ErrorIs(t, unpackErr, packed.ErrInvalidPayload)
	var payloadError *packed.PayloadError
	require.ErrorAs(t, unpackErr, &payloadError)
	assert.Equal(t, "validate", payloadError.Stage)
	return malformed
}

type publicationReaderFileSetFile struct {
	path    string
	mode    uint32
	content []byte
}

func (fixture *publicationReaderFixture) fileSetPublication(
	t *testing.T,
	files ...publicationReaderFileSetFile,
) (publication.SnapshotRecord, map[string][]byte) {
	t.Helper()
	entries := make([]publication.SnapshotEntry, 0, len(files))
	contents := make(map[string][]byte, len(files))
	for _, file := range files {
		blobCID := fixture.transport.storeBlob(t, file.content)
		entries = append(entries, publication.SnapshotEntry{
			Path: file.path, Mode: file.mode, Size: uint64(len(file.content)),
			Kind: publication.SnapshotEntryKindFile,
			Blob: publication.BlobReference{
				CID: blobCID, Size: uint64(len(file.content)), MIMEType: publication.BlobMIMEType,
			},
		})
		contents[file.path] = file.content
	}
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationID: [16]byte{0x62, 0x21},
		Segments: []publication.SnapshotSegment{{
			Target: fileSetServiceTargets()[0], Form: publication.SegmentFormEntries, Entries: entries,
		}},
	}
	snapshotRecord, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	snapshotCID, err := publication.RecordCID(snapshotRecord)
	require.NoError(t, err)
	headRecord, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault, SnapshotCID: snapshotCID,
	})
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	fixture.repository.setRecords(t, map[atproto.RecordKey][]byte{
		{Collection: publication.SnapshotNSID, RKey: key}:         snapshotRecord,
		{Collection: publication.HeadNSID, RKey: materialHeadKey}: headRecord,
	})
	return record, contents
}

func (fixture *publicationReaderFixture) forgetBlob(content []byte) {
	blob, err := atprototest.BuildBlob(content)
	if err != nil {
		panic(err)
	}
	fixture.transport.mu.Lock()
	delete(fixture.transport.blobs, blob.CID.String())
	fixture.transport.mu.Unlock()
}

func (fixture *publicationReaderFixture) substituteBlob(content, substitute []byte) {
	blob, err := atprototest.BuildBlob(content)
	if err != nil {
		panic(err)
	}
	fixture.transport.mu.Lock()
	fixture.transport.blobs[blob.CID.String()] = bytes.Clone(substitute)
	fixture.transport.mu.Unlock()
}

func fixtureFileSetFiles() []publicationReaderFileSetFile {
	return []publicationReaderFileSetFile{
		{path: "init.lua", mode: 0o600, content: []byte("synthetic file-set init")},
		{path: "lua/config/options.lua", mode: 0o644, content: []byte("synthetic file-set options")},
	}
}

func TestPublicationReaderReadsAFileSetPublicationWithVerifiedEntries(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
	fixture.fileSetPublication(t, fixtureFileSetFiles()...)

	view, err := fixture.reader.ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, view.Snapshots, 1)
	headRecord, err := publication.DecodeHead(view.Head)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), headRecord.PublicationSeq)
	assert.NotContains(t, string(view.Head), "blobCid")

	accepted, err := fixture.reader.ReadAcceptedPayload(ctx)
	require.NoError(t, err)
	assert.Equal(t, view.Head, accepted.View.Head)
	assert.Equal(t, publication.PayloadFormFileSet, accepted.Payload.Form)
	require.Len(t, accepted.Payload.Snapshot.Targets, 1)
	require.Len(t, accepted.Payload.Snapshot.Entries, 4)
	regular := 0
	for _, entry := range accepted.Payload.Snapshot.Entries {
		if entry.File.Kind == model.FileRegular {
			regular++
		}
	}
	assert.Equal(t, 2, regular)
	assert.Equal(t, accepted.Payload.Entries, accepted.Payload.Entries[:2])
	require.Len(t, accepted.Payload.Entries, 2)
	assert.Equal(t, "init.lua", accepted.Payload.Entries[0].Path)
	assert.Equal(t, uint32(0o600), accepted.Payload.Entries[0].Mode)
	assert.Equal(t, []byte("synthetic file-set init"), accepted.Payload.Entries[0].Content)
	assert.Equal(t, "lua/config/options.lua", accepted.Payload.Entries[1].Path)
	assert.Equal(t, uint32(0o644), accepted.Payload.Entries[1].Mode)
	assert.Equal(t, []byte("synthetic file-set options"), accepted.Payload.Entries[1].Content)
	assert.Equal(t, uint64(len("synthetic file-set init")), accepted.Payload.Entries[0].Size)
	assert.Equal(t, uint64(len("synthetic file-set options")), accepted.Payload.Entries[1].Size)
	assert.Equal(t, 2, fixture.transport.blobStreams)

	snapshot, err := accepted.Payload.PackedSnapshot()
	assert.Equal(t, model.Snapshot{}, snapshot)
	require.ErrorIs(t, err, publication.ErrFileSetPayload)
}

func TestPublicationReaderRefusesAMissingFileSetEntryBlobNamingThePath(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
	files := fixtureFileSetFiles()
	fixture.fileSetPublication(t, files...)
	fixture.forgetBlob(files[1].content)

	accepted, err := fixture.reader.ReadAcceptedPayload(ctx)
	assert.Equal(t, AcceptedPublication{}, accepted, "a partially fetched file-set payload was exposed")
	require.ErrorIs(t, err, ErrPublicationReaderAccepted)
	require.ErrorIs(t, err, publication.ErrFileSetPayload)
	require.ErrorIs(t, err, atproto.ErrReadBlobMissing)
	var refusal *publication.FileSetPayloadError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, files[1].path, refusal.EntryPath())
	assert.Equal(t, publication.FileSetReasonUnavailable, refusal.Reason)
	assert.Contains(t, err.Error(), files[1].path)
	assert.Equal(t, 2, fixture.transport.blobStreams, "the reader kept fetching after the refused entry")
}

func TestPublicationReaderRefusesAMismatchedFileSetEntryNamingThePath(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
	files := fixtureFileSetFiles()
	fixture.fileSetPublication(t, files...)
	fixture.substituteBlob(files[1].content, files[1].content[:len(files[1].content)-1])

	accepted, err := fixture.reader.ReadAcceptedPayload(ctx)
	assert.Equal(t, AcceptedPublication{}, accepted, "a partially fetched file-set payload was exposed")
	require.ErrorIs(t, err, ErrPublicationReaderAccepted)
	require.ErrorIs(t, err, publication.ErrFileSetPayload)
	require.ErrorIs(t, err, atproto.ErrReadBlobTruncated)
	var refusal *publication.FileSetPayloadError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, files[1].path, refusal.EntryPath())
	assert.Contains(t, err.Error(), files[1].path)
}

func TestPublicationReaderRefusesAFileSetPayloadWithAPartiallyAvailableEntrySet(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationReaderFixture(t, newATProtoMaterialRepository(t, atprotoMaterialDID))
	files := append(
		fixtureFileSetFiles(),
		publicationReaderFileSetFile{path: "lua/plugin/file-set.lua", mode: 0o600, content: []byte("file-set plugin")},
	)
	fixture.fileSetPublication(t, files...)
	fixture.forgetBlob(files[2].content)

	accepted, err := fixture.reader.ReadAcceptedPayload(ctx)
	assert.Equal(t, AcceptedPublication{}, accepted, "an incomplete file-set payload was exposed")
	assert.Empty(t, accepted.Payload.Entries)
	require.ErrorIs(t, err, publication.ErrFileSetPayload)
	var refusal *publication.FileSetPayloadError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, files[2].path, refusal.EntryPath())
	assert.Equal(t, 3, fixture.transport.blobStreams)
}

func carryTestBinding() publicationstate.Binding {
	binding := publicationstate.Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + binding.AccountDID
	return binding
}

func carryTestPacked(t *testing.T, target model.Target) (publicationdefinition, publication.SnapshotSegment) {
	t.Helper()
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{target},
		Entries: []model.Entry{{
			TargetID: target.ID,
			File: &model.FileEntry{
				Path: "init.lua", Kind: model.FileRegular, State: model.FilePresent, Mode: 0o644,
				Content: []byte("synthetic carried packed content"),
			},
		}},
	}
	packed, err := packed.PackTarget(snapshot, target.ID)
	require.NoError(t, err)
	cid, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	return publicationdefinition{payload: packed.Payload}, publication.SnapshotSegment{
		Target: target, Form: publication.SegmentFormPacked,
		Blob: publication.BlobReference{
			CID: cid, Size: uint64(len(packed.Payload)), MIMEType: publication.SnapshotBlobMIMEType,
		},
	}
}

type publicationdefinition struct {
	payload []byte
}

func carryTestEntries(
	t *testing.T,
	target model.Target,
) ([]publication.PayloadEntry, publication.SnapshotSegment, []publicationstate.AcceptedMaterialEntry) {
	t.Helper()
	contents := [][]byte{[]byte("synthetic carried entry one"), []byte("synthetic carried entry two")}
	paths := []string{"one.lua", "two.lua"}
	payload := make([]publication.PayloadEntry, 0, len(contents))
	segment := publication.SnapshotSegment{Target: target, Form: publication.SegmentFormEntries}
	material := make([]publicationstate.AcceptedMaterialEntry, 0, len(contents))
	for index, content := range contents {
		cid, err := publication.RawPayloadCID(content)
		require.NoError(t, err)
		segment.Entries = append(segment.Entries, publication.SnapshotEntry{
			Path: paths[index], Mode: 0o644, Size: uint64(len(content)),
			Kind: publication.SnapshotEntryKindFile,
			Blob: publication.BlobReference{
				CID: cid, Size: uint64(len(content)), MIMEType: publication.BlobMIMEType,
			},
		})
		payload = append(payload, publication.PayloadEntry{
			Path: paths[index], Mode: 0o644, Size: uint64(len(content)), Content: content,
		})
		material = append(material, publicationstate.AcceptedMaterialEntry{
			Path: paths[index], Mode: 0o644, Content: content,
		})
	}
	return payload, segment, material
}

func carryTestSummary(segment publication.SnapshotSegment) publicationstate.SegmentSummary {
	summary := publicationstate.SegmentSummary{
		TargetID: segment.Target.ID, Form: publicationFormOfSegment(segment),
	}
	switch segment.Form {
	case publication.SegmentFormPacked:
		summary.BlobCID = segment.Blob.CID
		summary.BlobSize = segment.Blob.Size
	case publication.SegmentFormEntries:
		for _, entry := range segment.Entries {
			summary.Entries = append(summary.Entries, publicationstate.PayloadEntryReference{
				Path: entry.Path, CID: entry.Blob.CID, Size: entry.Size,
			})
		}
	case publication.SegmentFormSettings:
		summary.Settings = publication.SettingsDigest(segment.Settings)
	}
	return summary
}

func carryTestTarget(id, path string) model.Target {
	return model.Target{
		ID: id, Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: path, Kind: model.SelectionDirectory},
	}
}

func carryTestConfiguration(id, path string) config.Config {
	return config.Config{Version: config.Version, Targets: []config.Target{{
		ID: id, Source: model.SourceFiles, Mode: config.BackupOnly,
		Root: &config.Root{Base: model.RootHome, Path: path, Kind: model.SelectionDirectory},
	}}}
}

func TestPublicationCarryKeepsAnAcceptedSegmentTheConfigurationDoesNotCarry(t *testing.T) {
	configured := carryTestTarget("current", "navi")
	carried := carryTestTarget("retired", "carried")
	definition, packedSegment := carryTestPacked(t, carried)
	_, entriesSegment, entriesMaterial := carryTestEntries(t, carried)
	_ = entriesSegment

	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{packedSegment},
	}
	material := publicationstate.AcceptedMaterial{
		SnapshotRecord: []byte{0x01},
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(packedSegment), Blob: definition.payload,
			Entries: entriesMaterial,
		}},
	}
	carry, err := publicationCarryOf(accepted, material, carryTestConfiguration(configured.ID, "navi"), nil)
	require.NoError(t, err)
	require.Len(t, carry.Segments, 1)
	assert.Equal(t, []string{"retired"}, carry.TargetIDs())

	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{configured},
		Entries: []model.Entry{{
			TargetID: configured.ID,
			File: &model.FileEntry{
				Path: "current.lua", Kind: model.FileRegular, State: model.FilePresent, Mode: 0o644,
				Content: []byte("synthetic current content"),
			},
		}},
	}
	binding := carryTestBinding()
	candidate, err := encodePublicationCandidateWithCarry(
		binding, snapshot, publicationstate.Floor{}, false, nil, carry, [16]byte{0x53},
	)
	require.NoError(t, err)
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 2)
	assert.Equal(t, "current", record.Segments[0].Target.ID)
	assert.Equal(t, "retired", record.Segments[1].Target.ID)
	assert.Equal(t, packedSegment, record.Segments[1], "the carried segment is not byte-identical")
	require.Len(t, candidate.Payloads, 2)
	assert.Equal(t, definition.payload, candidate.Payloads[1])
	require.Len(t, candidate.Segments, 2)
	assert.Equal(t, publicationstate.PayloadFormPacked, candidate.Segments[1].Form)
}

func TestPublicationCarryKeepsAnAcceptedEntriesSegment(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	payload, segment, material := carryTestEntries(t, target)
	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{segment},
	}
	acceptedMaterial := publicationstate.AcceptedMaterial{
		SnapshotRecord: []byte{0x01},
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(segment), Entries: material,
		}},
	}
	carry, err := publicationCarryOf(
		accepted, acceptedMaterial, carryTestConfiguration("current", "navi"), nil,
	)
	require.NoError(t, err)
	require.Len(t, carry.Segments, 1)
	assert.Equal(t, payload, carry.Entries["retired"])

	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{carryTestTarget("current", "navi")},
	}
	candidate, err := encodePublicationCandidateWithCarry(
		carryTestBinding(), snapshot, publicationstate.Floor{}, false, nil, carry, [16]byte{0x53},
	)
	require.NoError(t, err)
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, record.Segments, 2)
	assert.Equal(t, segment, record.Segments[1])
	require.Len(t, candidate.Entries, len(payload))
	assert.Equal(t, payload[0].Content, candidate.Entries[0].Content)
}

func TestPublicationCarryRefusesAPayloadThatDoesNotMatchTheAcceptedSummary(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	definition, segment := carryTestPacked(t, target)
	tampered := append([]byte(nil), definition.payload...)
	tampered[len(tampered)-1] ^= 0xff

	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{segment},
	}
	material := publicationstate.AcceptedMaterial{
		SnapshotRecord: []byte{0x01},
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(segment), Blob: tampered,
		}},
	}
	_, err := publicationCarryOf(accepted, material, carryTestConfiguration("current", "navi"), nil)
	require.ErrorIs(t, err, ErrPublicationCarry)

	material.Segments[0].Blob = definition.payload
	carry, err := publicationCarryOf(accepted, material, carryTestConfiguration("current", "navi"), nil)
	require.NoError(t, err)
	assert.False(t, carry.Empty())
}

func TestPublicationCarryRefusesAnEntryWhoseContentDoesNotMatchTheRecord(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	_, segment, material := carryTestEntries(t, target)
	material[0].Content = []byte("substituted content")
	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{segment},
	}
	acceptedMaterial := publicationstate.AcceptedMaterial{
		SnapshotRecord: []byte{0x01},
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(segment), Entries: material,
		}},
	}
	_, err := publicationCarryOf(
		accepted, acceptedMaterial, carryTestConfiguration("current", "navi"), nil,
	)
	require.ErrorIs(t, err, ErrPublicationCarry)
}

func TestPublicationCarryIgnoresAConfiguredTarget(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	definition, segment := carryTestPacked(t, target)
	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{segment},
	}
	material := publicationstate.AcceptedMaterial{
		SnapshotRecord: []byte{0x01},
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(segment), Blob: definition.payload,
		}},
	}
	carry, err := publicationCarryOf(
		accepted, material, carryTestConfiguration("retired", "carried"), nil,
	)
	require.NoError(t, err)
	assert.True(t, carry.Empty())
}

func TestPublicationCarryRefusesWithoutTheAcceptedMaterialForASegment(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	_, segment := carryTestPacked(t, target)
	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{segment},
	}
	_, err := publicationCarryOf(
		accepted,
		publicationstate.AcceptedMaterial{SnapshotRecord: []byte{0x01}},
		carryTestConfiguration("current", "navi"),
		nil,
	)
	require.ErrorIs(t, err, ErrPublicationCarry)
}

func TestPublicationDropRefusalRequiresASortedUniquePublishedSubset(t *testing.T) {
	first := carryTestTarget("first", "first")
	second := carryTestTarget("second", "second")
	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51},
		Segments: []publication.SnapshotSegment{
			{Target: first, Form: publication.SegmentFormSettings},
			{Target: second, Form: publication.SegmentFormSettings},
		},
	}
	configuration := carryTestConfiguration("current", "navi")

	require.NoError(t, publicationDropRefusal([]string{"first"}, accepted, configuration))
	require.NoError(t, publicationDropRefusal(nil, accepted, configuration))
	require.ErrorIs(
		t, publicationDropRefusal([]string{"second", "first"}, accepted, configuration),
		ErrPublicationCarry, "an unsorted drop set was accepted",
	)
	require.ErrorIs(
		t, publicationDropRefusal([]string{"first", "first"}, accepted, configuration),
		ErrPublicationCarry, "a duplicated drop id was accepted",
	)
	require.ErrorIs(
		t, publicationDropRefusal([]string{"unknown"}, accepted, configuration),
		ErrPublicationCarry, "an unpublished drop id was accepted",
	)
	require.ErrorIs(
		t, publicationDropRefusal(
			[]string{"first", "second"}, accepted, config.Config{Version: config.Version},
		),
		ErrPublicationCarry, "a drop set that empties the union was accepted",
	)
	require.NoError(
		t, publicationDropRefusal([]string{"first", "second"}, accepted, configuration),
		"dropping every accepted target beside a new configured one was refused",
	)
}

func TestPublicationDropRefusalAllowsDroppingEveryAcceptedTargetWhenANewOneJoins(t *testing.T) {
	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51},
		Segments: []publication.SnapshotSegment{{
			Target: carryTestTarget("first", "first"), Form: publication.SegmentFormSettings,
		}},
	}
	configuration := carryTestConfiguration("current", "navi")
	require.NoError(t, publicationDropRefusal([]string{"first"}, accepted, configuration))
}

func TestPublicationCarryComposesAnEmptyUnionAsARefusal(t *testing.T) {
	accepted := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51},
		Segments: []publication.SnapshotSegment{{
			Target: carryTestTarget("first", "first"), Form: publication.SegmentFormSettings,
		}},
	}
	material := publicationstate.AcceptedMaterial{
		SnapshotRecord: []byte{0x01},
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(accepted.Segments[0]),
		}},
	}
	carry, err := publicationCarryOf(accepted, material, config.Config{Version: config.Version}, []string{"first"})
	require.NoError(t, err)
	assert.True(t, carry.Empty())
	snapshot := model.Snapshot{Version: model.SnapshotVersion}
	_, err = encodePublicationCandidateWithCarry(
		carryTestBinding(), snapshot, publicationstate.Floor{}, false, nil, carry, [16]byte{0x53},
	)
	require.ErrorIs(t, err, ErrPublicationCarry)
}

var _ = context.Background

func TestPublicationCarryOfRecordKeepsUnconfiguredSegmentsOnly(t *testing.T) {
	first := carryTestTarget("first", "first")
	second := carryTestTarget("second", "second")
	_, firstSegment := carryTestPacked(t, first)
	_, secondSegment := carryTestPacked(t, second)
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51},
		Segments:      []publication.SnapshotSegment{firstSegment, secondSegment},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)

	carry, err := PublicationCarryOfRecord(raw, carryTestConfiguration("first", "first"), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"second"}, carry.TargetIDs())

	carry, err = PublicationCarryOfRecord(
		raw, carryTestConfiguration("first", "first"), []string{"second"},
	)
	require.NoError(t, err)
	assert.True(t, carry.Empty())

	_, err = PublicationCarryOfRecord([]byte{0x00}, carryTestConfiguration("first", "first"), nil)
	require.ErrorIs(t, err, ErrPublicationCarry)
}

func TestPublicationCarryOfRecordAndMaterialEncodeTheSameRecord(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	definition, segment := carryTestPacked(t, target)
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{segment},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	configuration := carryTestConfiguration("current", "navi")
	material := publicationstate.AcceptedMaterial{
		SnapshotRecord: raw,
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(segment), Blob: definition.payload,
		}},
	}
	verified, err := publicationCarryOf(record, material, configuration, nil)
	require.NoError(t, err)
	previewed, err := PublicationCarryOfRecord(raw, configuration, nil)
	require.NoError(t, err)

	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{carryTestTarget("current", "navi")},
	}
	binding := carryTestBinding()
	fromStore, err := encodePublicationCandidateWithCarry(
		binding, snapshot, publicationstate.Floor{}, false, nil, verified, [16]byte{0x53},
	)
	require.NoError(t, err)
	fromPreview, err := encodePublicationCandidateWithCarry(
		binding, snapshot, publicationstate.Floor{}, false, nil, previewed, [16]byte{0x53},
	)
	require.NoError(t, err)
	storeCID, err := publication.RecordCID(fromStore.SnapshotRecord)
	require.NoError(t, err)
	previewCID, err := publication.RecordCID(fromPreview.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, storeCID, previewCID, "the preview and the store carry produced different records")
	assert.Equal(t, fromStore.SnapshotRecord, fromPreview.SnapshotRecord)
}

func TestVerifyPublicationProposalRecordBindsTheDropSetToTheOmittedTargets(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	_, segment := carryTestPacked(t, target)
	summaries := []publicationstate.SegmentSummary{carryTestSummary(segment)}
	carried, err := publicationstate.EncodeSegmentSummaries(summaries)
	require.NoError(t, err)
	record := PublicationProposalRecord{
		Version:    publicationProposalRecordVersion,
		Binding:    carryTestBinding(),
		DatabaseID: [32]byte{0x64}, Generation: 1, FloorRevision: 1,
		CandidateRecordCID: []byte{0x66}, Form: publication.PayloadFormPacked,
		Segments:       carried,
		Drop:           []string{"retired"},
		PayloadsDigest: [32]byte{0x67},
		Review: publicationstate.LocalReviewContext{
			SelectionDigest: [32]byte{0x68}, SelectionRevision: 1,
			ApprovalDigest: [32]byte{0x69}, ApprovalRevision: 1,
		},
		PublicationID: [16]byte{0x71}, Lifecycle: publicationstate.AttemptPrepared,
		Confirmation: [32]byte{0x6a},
	}
	require.Error(t, VerifyPublicationProposalRecord(record), "a drop id that the record still carries was accepted")

	record.Drop = []string{"elsewhere"}
	require.NoError(t, VerifyPublicationProposalRecord(record))
	record.Drop = []string{"twice", "twice"}
	require.Error(t, VerifyPublicationProposalRecord(record))
}

func TestPublicationCarryOfAcceptedMatchesTheRecordCarry(t *testing.T) {
	target := carryTestTarget("retired", "carried")
	definition, segment := carryTestPacked(t, target)
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: [32]byte{0x62},
		PublicationID: [16]byte{0x51}, Segments: []publication.SnapshotSegment{segment},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	configuration := carryTestConfiguration("current", "navi")
	material := publicationstate.AcceptedMaterial{
		SnapshotRecord: raw,
		Segments: []publicationstate.AcceptedMaterialSegment{{
			Summary: carryTestSummary(segment), Blob: definition.payload,
		}},
	}
	accepted, err := PublicationCarryOfAccepted(raw, material, configuration, nil)
	require.NoError(t, err)
	recordOnly, err := PublicationCarryOfRecord(raw, configuration, nil)
	require.NoError(t, err)
	assert.Equal(t, recordOnly.TargetIDs(), accepted.TargetIDs(),
		"the reviewed preview and the pushed carry disagree about which targets are carried")

	_, err = PublicationCarryOfAccepted(nil, material, configuration, nil)
	require.ErrorIs(t, err, ErrPublicationCarry)
	tampered := material
	tampered.Segments = []publicationstate.AcceptedMaterialSegment{{
		Summary: carryTestSummary(segment), Blob: append([]byte(nil), definition.payload...),
	}}
	tampered.Segments[0].Blob[len(tampered.Segments[0].Blob)-1] ^= 0xff
	_, err = PublicationCarryOfAccepted(raw, tampered, configuration, nil)
	require.ErrorIs(t, err, ErrPublicationCarry)
}
