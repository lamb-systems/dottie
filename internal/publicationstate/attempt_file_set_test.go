package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
)

type fileSetAttemptFixture struct {
	binding Binding
	raw     []byte
	head    []byte
	key     string
	entries []publication.PayloadEntry
}

func newFileSetAttemptFixture(t *testing.T, paths []string) fileSetAttemptFixture {
	t.Helper()
	entries := make([]publication.SnapshotEntry, 0, len(paths))
	supplied := make([]publication.PayloadEntry, 0, len(paths))
	for _, path := range paths {
		content := []byte("synthetic file-set entry for " + path)
		cid, err := publication.RawPayloadCID(content)
		require.NoError(t, err)
		entries = append(entries, publication.SnapshotEntry{
			Path: path, Mode: 0o600, Size: uint64(len(content)), Kind: publication.SnapshotEntryKindFile,
			Blob: publication.BlobReference{
				CID: cid, Size: uint64(len(content)), MIMEType: publication.BlobMIMEType,
			},
		})
		supplied = append(supplied, publication.PayloadEntry{
			Path: path, Mode: 0o600, Size: uint64(len(content)), Content: content,
		})
	}
	binding := Binding{AccountDID: testDID, Backend: BackendPublicRepo, Repository: "at://" + testDID}
	binding.Vault[0] = 9
	var publicationID [16]byte
	publicationID[0] = 0x42
	record := publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          binding.Vault,
		PublicationID:  publicationID,
		PublicationSeq: 0,
		Parent:         []byte{},
		Segments: []publication.SnapshotSegment{
			{Target: fileSetTestTargets()[0], Form: publication.SegmentFormEntries, Entries: entries},
		},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          binding.Vault,
		PublicationSeq: 0,
		SnapshotCID:    recordCID,
	})
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	return fileSetAttemptFixture{
		binding: binding,
		raw:     raw,
		head:    head,
		key:     key,
		entries: supplied,
	}
}

func (f fileSetAttemptFixture) view() SuppliedRepositoryView {
	return SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           ViewScopeWholeRepository,
		SuppliedContext: SuppliedContext{RepositoryRevision: "revision-1", RepositoryDigest: []byte{1, 2, 3}},
	}
}

func (f fileSetAttemptFixture) currentView() SuppliedRepositoryView {
	view := f.view()
	view.Head = bytes.Clone(f.head)
	view.Snapshots = []SnapshotBlock{{Key: f.key, Raw: bytes.Clone(f.raw)}}
	return view
}

func (f fileSetAttemptFixture) candidate() CandidateInput {
	entries := make([]publication.PayloadEntry, 0, len(f.entries))
	for _, entry := range f.entries {
		entries = append(entries, publication.PayloadEntry{
			Path: entry.Path, Mode: entry.Mode, Size: entry.Size, Content: bytes.Clone(entry.Content),
		})
	}
	segments, payloads := fixtureCandidateSegments(f.raw, nil)
	return CandidateInput{
		SnapshotKey:    f.key,
		SnapshotRecord: bytes.Clone(f.raw),
		HeadRecord:     bytes.Clone(f.head),
		Entries:        entries,
		Segments:       segments,
		Payloads:       payloads,
	}
}

func (f fileSetAttemptFixture) references() []PayloadEntryReference {
	references := make([]PayloadEntryReference, 0, len(f.entries))
	for _, entry := range f.entries {
		cid, err := publication.RawPayloadCID(entry.Content)
		if err != nil {
			return nil
		}
		references = append(references, PayloadEntryReference{
			Path: entry.Path, CID: cid, Size: uint64(len(entry.Content)),
		})
	}
	return references
}

func fileSetFixture(t *testing.T) fileSetAttemptFixture {
	return newFileSetAttemptFixture(t, []string{"init.lua", "lua/config/options.lua", "lua/plugin/init.lua"})
}

func stageFileSetAttempt(
	t *testing.T,
	store *Store,
	f fileSetAttemptFixture,
	view SuppliedRepositoryView,
	review LocalReviewContext,
) Attempt {
	t.Helper()
	candidate := f.candidate()
	proposal, err := store.PrepareAttempt(context.Background(), candidate, view, review)
	require.NoError(t, err)
	assert.Equal(t, AttemptGenesis, proposal.Kind)
	assert.Len(t, proposal.CandidateSegments, 1)
	assert.Equal(t, PayloadFormFileSet, proposal.CandidateSegments[0].Form)
	attempt, err := store.CreateAttempt(
		context.Background(),
		proposal.StateToken,
		candidate,
		view,
		review,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	require.NotNil(t, testFileSet(attempt))
	assert.Nil(t, testBlobCID(attempt))
	assert.Equal(t, uint64(0), testBlobSize(attempt))
	return attempt
}

func beginFileSetUpload(
	t *testing.T,
	store *Store,
	attempt Attempt,
	view SuppliedRepositoryView,
	review LocalReviewContext,
) UploadMaterial {
	t.Helper()
	proposal, err := store.PrepareDispatch(context.Background(), attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	material, err := store.BeginUpload(
		context.Background(),
		attempt.ID,
		proposal.StateToken,
		view,
		review,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	return material
}

func TestFileSetAttemptStagesUploadsSubmitsAndReadsBack(t *testing.T) {
	ctx := context.Background()
	f := fileSetFixture(t)
	store, directory := newStore(t, fixture{t: t, binding: f.binding})
	defer store.Close()
	view := f.view()
	review := attemptReview()
	attempt := stageFileSetAttempt(t, store, f, view, review)
	require.Len(t, fileSetEntries(attempt), 3)

	for _, entry := range f.entries {
		info, err := os.Stat(filepath.Join(directory, payloadDirectoryName, payloadBasename(entry.Content)))
		require.NoError(t, err)
		assert.Equal(t, int64(len(entry.Content)), info.Size())
	}
	var objects, refs int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&objects))
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs").Scan(&refs))
	assert.Equal(t, 3, objects)
	assert.Equal(t, 0, refs)

	staged, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	require.Len(t, staged.Entries, 3)
	assert.Empty(t, acceptedPayload(staged))
	for index, entry := range f.entries {
		assert.Equal(t, entry.Path, staged.Entries[index].Path)
		assert.Equal(t, entry.Mode, staged.Entries[index].Mode)
		assert.Equal(t, entry.Content, staged.Entries[index].Content)
	}

	upload := beginFileSetUpload(t, store, attempt, view, review)
	assert.Empty(t, uploadPayload(upload))
	assert.Empty(t, testUploadBlob(upload).CID)
	require.Len(t, upload.Entries, 3)
	for index, entry := range f.entries {
		cid, err := publication.RawPayloadCID(entry.Content)
		require.NoError(t, err)
		assert.Equal(t, entry.Path, upload.Entries[index].Path)
		assert.Equal(t, cid, upload.Entries[index].Blob.CID)
		assert.Equal(t, uint64(len(entry.Content)), upload.Entries[index].Blob.Size)
		assert.Equal(t, entry.Content, upload.Entries[index].Payload)
	}
	uploaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, uploaded.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, uploaded.Outcome)

	submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	submission, err := store.BeginFileSetSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		view,
		review,
		submissionProposal.Confirmation,
		f.references(),
	)
	require.NoError(t, err)
	assert.Equal(t, PayloadFormFileSet, submission.PayloadForm)
	assert.Equal(t, f.references(), submission.Entries)
	assert.Equal(t, f.raw, submission.SnapshotRecord)
	assert.Equal(t, f.head, submission.HeadRecord)
	assert.True(t, submission.RequiresAtomicBatch)
	assert.True(t, submission.SnapshotCreateOnly)
	submitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptMayHaveSubmitted, submitted.Lifecycle)
	assert.Equal(t, OutcomeUnresolved, submitted.Outcome)

	resolution, err := store.ResolveAttempt(ctx, attempt.ID, submitted.StateDigest, view)
	require.NoError(t, err)
	assert.Equal(t, OutcomeAbsentUnresolved, resolution.Outcome)
	readBack, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	require.Len(t, readBack.Entries, 3)
	for index, entry := range f.entries {
		assert.Equal(t, entry.Path, readBack.Entries[index].Path)
		assert.Equal(t, entry.Content, readBack.Entries[index].Content)
	}

	extended := f.view()
	extended.Head = bytes.Clone(f.head)
	extended.Snapshots = []SnapshotBlock{{Key: f.key, Raw: bytes.Clone(f.raw)}}
	current, err := store.ResolveAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, extended)
	require.NoError(t, err)
	assert.Equal(t, OutcomeCurrent, current.Outcome)
	assert.Equal(t, f.key, current.Attempt.SnapshotKey)
	require.NotEmpty(t, current.Evidence)
}

func TestPackedAttemptMaterialsKeepTheSinglePackedPayload(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, empty, review)
	require.NoError(t, err)
	candidateCID, err := publication.RawPayloadCID(acceptedPayload(candidate))
	require.NoError(t, err)
	assert.Equal(t, candidateCID, proposal.CandidateSegments[0].BlobCID)
	assert.Equal(t, uint64(len(acceptedPayload(candidate))), proposal.CandidateSegments[0].BlobSize)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, empty, review, proposal.Confirmation)
	require.NoError(t, err)
	assert.Nil(t, testFileSet(attempt))

	upload := beginFileSetPackedUpload(t, store, attempt, empty, review)
	assert.Empty(t, upload.Entries)
	assert.Equal(t, acceptedPayload(candidate), uploadPayload(upload))
	assert.NotEmpty(t, testUploadBlob(upload).CID)

	submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, empty, review)
	require.NoError(t, err)
	submission, err := store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		empty,
		review,
		submissionProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, PayloadFormPacked, submission.PayloadForm)
	assert.Empty(t, acceptedEntries(submission))
}

func beginFileSetPackedUpload(
	t *testing.T,
	store *Store,
	attempt Attempt,
	view SuppliedRepositoryView,
	review LocalReviewContext,
) UploadMaterial {
	t.Helper()
	proposal, err := store.PrepareDispatch(context.Background(), attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	material, err := store.BeginUpload(
		context.Background(),
		attempt.ID,
		proposal.StateToken,
		view,
		review,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	return material
}

func TestFileSetSubmissionRefusesAnIncompleteUploadedEntryList(t *testing.T) {
	ctx := context.Background()
	f := fileSetFixture(t)
	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	defer store.Close()
	view := f.view()
	review := attemptReview()
	attempt := stageFileSetAttempt(t, store, f, view, review)
	beginFileSetUpload(t, store, attempt, view, review)

	references := f.references()
	partial := [][]PayloadEntryReference{
		references[:2],
		references[1:],
		{references[0], references[2], references[1]},
		{{}, references[1], references[2]},
		append(append([]PayloadEntryReference{}, references...), PayloadEntryReference{
			Path: "extra.lua", CID: references[0].CID, Size: references[0].Size,
		}),
		{},
	}
	for index, uploaded := range partial {
		proposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
		require.NoError(t, err)
		_, err = store.BeginFileSetSubmission(
			ctx,
			attempt.ID,
			proposal.StateToken,
			view,
			review,
			proposal.Confirmation,
			uploaded,
		)
		requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonUploadIncomplete)
		blocked, err := store.LoadAttempt(ctx, attempt.ID)
		require.NoError(t, err, index)
		assert.Equal(t, AttemptUploadStarted, blocked.Lifecycle, index)
		assert.Equal(t, OutcomeNotSubmitted, blocked.Outcome, index)
		assert.Empty(t, blocked.Blocked, index)
	}
	active, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, attempt.ID, active.ID)

	proposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = store.BeginSubmission(
		ctx,
		attempt.ID,
		proposal.StateToken,
		view,
		review,
		proposal.Confirmation,
	)
	requireErrorMetadata(t, err, ErrUnsupported, StageDispatch, ReasonPayloadForm)

	submitted, err := store.BeginFileSetSubmission(
		ctx,
		attempt.ID,
		proposal.StateToken,
		view,
		review,
		proposal.Confirmation,
		references,
	)
	require.NoError(t, err)
	assert.Equal(t, PayloadFormFileSet, submitted.PayloadForm)
	after, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptMayHaveSubmitted, after.Lifecycle)
}

func TestFileSetAttemptRejectionRetiresAfterSuccessfulUploads(t *testing.T) {
	ctx := context.Background()
	f := fileSetFixture(t)
	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	defer store.Close()
	view := f.view()
	review := attemptReview()
	attempt := stageFileSetAttempt(t, store, f, view, review)
	beginFileSetUpload(t, store, attempt, view, review)
	proposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = store.BeginFileSetSubmission(
		ctx,
		attempt.ID,
		proposal.StateToken,
		view,
		review,
		proposal.Confirmation,
		f.references(),
	)
	require.NoError(t, err)
	submitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	rejected, err := store.RejectAttempt(ctx, attempt.ID, submitted.StateDigest)
	require.NoError(t, err)
	assert.Equal(t, OutcomeRejected, rejected.Outcome)
	assert.Equal(t, AttemptRetiredAbandoned, rejected.Lifecycle)
	_, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	var retained int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications").Scan(&retained))
	assert.Equal(t, 0, retained)
}

func TestFileSetAttemptMidUploadFailureStaysBlockingAndAbandonable(t *testing.T) {
	ctx := context.Background()
	f := fileSetFixture(t)
	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	defer store.Close()
	view := f.view()
	review := attemptReview()
	attempt := stageFileSetAttempt(t, store, f, view, review)
	upload := beginFileSetUpload(t, store, attempt, view, review)
	require.Len(t, upload.Entries, 3)

	failed, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, failed.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, failed.Outcome)
	_, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	require.True(t, present)

	proposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = store.BeginFileSetSubmission(
		ctx,
		attempt.ID,
		proposal.StateToken,
		view,
		review,
		proposal.Confirmation,
		f.references()[:1],
	)
	requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonUploadIncomplete)

	abandonProposal, err := store.PrepareAbandon(ctx, attempt.ID, nil)
	require.NoError(t, err)
	abandoned, err := store.AbandonAttempt(
		ctx,
		attempt.ID,
		abandonProposal.StateToken,
		nil,
		abandonProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, abandoned.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, abandoned.Outcome)
	_, present, err = store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, present)
}

func TestFileSetCustodyRefusesAStoredObjectThatContradictsItsEntry(t *testing.T) {
	ctx := context.Background()
	f := fileSetFixture(t)
	store, directory := newStore(t, fixture{t: t, binding: f.binding})
	defer store.Close()
	view := f.view()
	review := attemptReview()
	attempt := stageFileSetAttempt(t, store, f, view, review)

	target := f.entries[1]
	path := filepath.Join(directory, payloadDirectoryName, payloadBasename(target.Content))
	original := bytes.Clone(target.Content)
	require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte{'x'}, len(original)), 0o600))
	_, err := store.ReadCandidate(ctx, attempt.ID)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateCorrupt)
	require.NoError(t, os.WriteFile(path, original, 0o600))

	require.NoError(t, os.Truncate(path, int64(len(original))-1))
	_, err = store.ReadCandidate(ctx, attempt.ID)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateUnsafe)
	require.NoError(t, os.WriteFile(path, original, 0o600))

	cid, err := publication.RawPayloadCID(original)
	require.NoError(t, err)
	name := payloadBasename(original)
	require.NoError(t, validateFileSetEntryForCustody(original, publication.BlobReference{
		CID: cid, Size: uint64(len(original)), MIMEType: publication.BlobMIMEType,
	}, name))
	require.ErrorIs(t, validateFileSetEntryForCustody(original, publication.BlobReference{
		CID: f.entries[0].Content, Size: uint64(len(original)),
	}, name), errInvalidPayloadInput)
	require.ErrorIs(t, validateFileSetEntryForCustody(original, publication.BlobReference{
		CID: cid, Size: uint64(len(original)) + 1,
	}, name), errInvalidPayloadInput)

	readBack, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	require.Len(t, readBack.Entries, 3)
	for index, entry := range f.entries {
		assert.Equal(t, entry.Content, readBack.Entries[index].Content)
	}
}

func TestFileSetEntryCustodyProofKeepsThePackedDecode(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	cid, err := publication.RawPayloadCID(f.payload)
	require.NoError(t, err)
	blob := publication.BlobReference{
		CID: cid, Size: uint64(len(f.payload)), MIMEType: publication.SnapshotBlobMIMEType,
	}
	require.NoError(t, validatePayloadForCustody(f.payload, blob, payloadBasename(f.payload)))
	require.NoError(t, validateFileSetEntryForCustody(f.payload, blob, payloadBasename(f.payload)))

	plain := []byte("synthetic plain entry")
	plainCID, err := publication.RawPayloadCID(plain)
	require.NoError(t, err)
	plainBlob := publication.BlobReference{
		CID: plainCID, Size: uint64(len(plain)), MIMEType: publication.BlobMIMEType,
	}
	require.NoError(t, validateFileSetEntryForCustody(plain, plainBlob, payloadBasename(plain)))
	require.ErrorIs(
		t,
		validatePayloadForCustody(plain, plainBlob, payloadBasename(plain)),
		errInvalidPayloadInput,
	)
}

func TestFileSetAttemptFinalizesAndReopensRetainedPosition(t *testing.T) {
	ctx := context.Background()
	f := fileSetFixture(t)
	store, directory := newStore(t, fixture{t: t, binding: f.binding})
	review := attemptReview()
	submitted := submitFileSetAttempt(t, store, f, f.view(), review)
	finalized, err := store.FinalizeAttempt(ctx, submitted.ID, submitted.StateDigest, f.currentView())
	require.NoError(t, err)
	assertFileSetRetainedPosition(t, store, f, directory, submitted.ID, finalized.Floor)

	reopened := reopenFileSetStore(t, store, directory, f.binding)
	loaded, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, finalized.Floor, loaded)
	state, err := reopened.readState(ctx, reopened.db, StageLoad)
	require.NoError(t, err)
	require.NotNil(t, state.floor)
	assert.Equal(t, finalized.Floor, *state.floor)
}

func TestLargeFileSetAttemptFinalizesWithEncodedFloorUnderTheCap(t *testing.T) {
	ctx := context.Background()
	f := newLargeFileSetFixture(t)
	require.Greater(t, len(f.raw), publication.MaxRecordBytes)
	store, directory := newStore(t, fixture{t: t, binding: f.binding})
	review := attemptReview()
	submitted := submitFileSetAttempt(t, store, f, f.view(), review)
	finalized, err := store.FinalizeAttempt(ctx, submitted.ID, submitted.StateDigest, f.currentView())
	require.NoError(t, err)
	encodedFloor, err := encodeFloor(finalized.Floor)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(encodedFloor), 65536)
	assertFileSetRetainedPosition(t, store, f, directory, submitted.ID, finalized.Floor)

	reopened := reopenFileSetStore(t, store, directory, f.binding)
	loaded, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, finalized.Floor, loaded)
}

func submitFileSetAttempt(
	t *testing.T,
	store *Store,
	f fileSetAttemptFixture,
	view SuppliedRepositoryView,
	review LocalReviewContext,
) Attempt {
	t.Helper()
	ctx := context.Background()
	attempt := stageFileSetAttempt(t, store, f, view, review)
	beginFileSetUpload(t, store, attempt, view, review)
	proposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = store.BeginFileSetSubmission(
		ctx,
		attempt.ID,
		proposal.StateToken,
		view,
		review,
		proposal.Confirmation,
		f.references(),
	)
	require.NoError(t, err)
	submitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, AttemptMayHaveSubmitted, submitted.Lifecycle)
	return submitted
}

func assertFileSetRetainedPosition(
	t *testing.T,
	store *Store,
	f fileSetAttemptFixture,
	directory string,
	id [16]byte,
	floor Floor,
) {
	t.Helper()
	ctx := context.Background()
	attempt, err := store.LoadAttempt(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredSuccess, attempt.Lifecycle)
	assert.Equal(t, OutcomeCurrent, attempt.Outcome)
	require.NotNil(t, testFileSet(attempt))
	assert.Equal(t, f.references(), fileSetEntries(attempt))
	assert.Empty(t, testBlobCID(attempt))
	assert.Equal(t, uint64(0), testBlobSize(attempt))

	assert.Equal(t, f.key, floor.SnapshotKey)
	require.NotNil(t, testFileSet(floor))
	assert.Equal(t, f.references(), fileSetEntries(floor))
	assert.Empty(t, testBlobCID(floor))
	assert.Equal(t, uint64(0), testBlobSize(floor))

	var segmentsValue any
	require.NoError(t, store.db.QueryRowContext(
		ctx,
		"SELECT segments FROM retained_publications WHERE attempt_id=?",
		id[:],
	).Scan(&segmentsValue))
	encodedSegments, segmentsOK := segmentsValue.([]byte)
	require.True(t, segmentsOK)
	retainedSegments, err := decodeSegmentSummaries(encodedSegments)
	require.NoError(t, err)
	assert.Equal(t, summariesOfRecord(f.recordSegments()), retainedSegments)
	assert.Equal(t, f.references(), fileSetEntries(retainedSegments))

	for _, query := range []string{
		"SELECT COUNT(*) FROM accepted_material_refs",
		"SELECT COUNT(*) FROM active_publication_attempt",
		"SELECT COUNT(*) FROM pending_genesis",
	} {
		var count int
		require.NoError(t, store.db.QueryRowContext(ctx, query).Scan(&count))
		assert.Equal(t, 0, count, query)
	}
	for _, query := range []string{
		"SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?",
		"SELECT COUNT(*) FROM attempt_reservations WHERE attempt_id=?",
	} {
		var count int
		require.NoError(t, store.db.QueryRowContext(ctx, query, id[:]).Scan(&count))
		assert.Equal(t, 0, count, query)
	}
	var objects int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&objects))
	assert.Equal(t, len(f.entries), objects)
	for _, entry := range f.entries {
		_, err := os.Stat(filepath.Join(directory, payloadDirectoryName, payloadBasename(entry.Content)))
		require.NoError(t, err)
	}
	_, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, present)
}

func reopenFileSetStore(t *testing.T, store *Store, directory string, binding Binding) *Store {
	t.Helper()
	require.NoError(t, store.Close())
	reopened, err := Open(directory, binding)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, reopened.Close()) })
	return reopened
}

func TestFileSetAttemptFinalizationAdmissionBudgetsTheFileSetFloor(t *testing.T) {
	ctx := context.Background()
	f := newLargeFileSetFixture(t)
	candidate := f.candidate()
	view := f.view()
	review := attemptReview()

	baseline, _ := newStore(t, fixture{t: t, binding: f.binding})
	unmodeled := finalizationHistoryBound(t, baseline, candidate, view, review, false)
	submitted := submitFileSetAttempt(t, baseline, f, view, review)
	_, err := baseline.FinalizeAttempt(ctx, submitted.ID, submitted.StateDigest, f.currentView())
	require.NoError(t, err)
	modeled := fileSetCompletionHistoryBytes(t, baseline, f)
	require.Greater(t, modeled, unmodeled)
	require.NoError(t, baseline.Close())

	underLimits := DefaultLimits()
	underLimits.HistoryEvidenceBytes = modeled - 1
	under, underDirectory := openAttemptStoreWithLimits(t, fixture{t: t, binding: f.binding}, underLimits)
	_, err = under.PrepareAttempt(ctx, candidate, view, review)
	requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
	assertNoAttemptCustodyMutation(t, under, underDirectory)
	require.NoError(t, under.Close())

	exactLimits := DefaultLimits()
	exactLimits.HistoryEvidenceBytes = modeled
	exact, exactDirectory := openAttemptStoreWithLimits(t, fixture{t: t, binding: f.binding}, exactLimits)
	exactSubmitted := submitFileSetAttempt(t, exact, f, view, review)
	finalized, err := exact.FinalizeAttempt(
		ctx,
		exactSubmitted.ID,
		exactSubmitted.StateDigest,
		f.currentView(),
	)
	require.NoError(t, err)
	assertFileSetRetainedPosition(t, exact, f, exactDirectory, exactSubmitted.ID, finalized.Floor)
	require.NoError(t, exact.Close())

	reopened, err := OpenWithLimits(exactDirectory, f.binding, exactLimits)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, reopened.Close()) })
	loaded, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, finalized.Floor, loaded)
}

func fileSetCompletionHistoryBytes(t *testing.T, store *Store, f fileSetAttemptFixture) uint64 {
	t.Helper()
	var bodyValue any
	require.NoError(t,
		store.db.QueryRowContext(context.Background(), "SELECT body FROM accepted_events WHERE revision=1").
			Scan(&bodyValue))
	body, bodyOK := rawBytes(bodyValue)
	require.True(t, bodyOK)
	recordCID, err := publication.RecordCID(f.raw)
	require.NoError(t, err)
	limits := DefaultLimits()
	encodedContext, err := canonicalJSON(contextToWire(f.view().SuppliedContext))
	require.NoError(t, err)
	require.LessOrEqual(t, len(encodedContext), int(limits.SuppliedContextBytes))
	record := validatedRecord{
		ref: RecordReference{Key: f.key, CID: recordCID, Sequence: 0},
		raw: f.raw,
	}
	return uint64(len(body)+32+8) + recordLogicalBytes(record) +
		uint64(limits.SuppliedContextBytes) - uint64(len(encodedContext))
}

func TestOversizedFileSetAttemptRefusesFinalizationAdmission(t *testing.T) {
	ctx := context.Background()
	f := newFileSetAttemptFixture(t, oversizedFloorFileSetPaths())
	require.Greater(t, len(f.raw), publication.MaxRecordBytes)
	store, directory := newStore(t, fixture{t: t, binding: f.binding})
	_, err := store.PrepareAttempt(ctx, f.candidate(), f.view(), attemptReview())
	requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
	assertNoAttemptCustodyMutation(t, store, directory)
	require.NoError(t, store.Close())
}

func TestAcceptedFloorRefusesOversizedEncodedFileSetFloor(t *testing.T) {
	ctx := context.Background()
	f := newFileSetAttemptFixture(t, oversizedFloorFileSetPaths())
	require.Greater(t, len(f.raw), publication.MaxRecordBytes)
	store, directory := newStore(t, fixture{t: t, binding: f.binding})
	state, err := store.readState(ctx, store.db, StageFinalize)
	require.NoError(t, err)
	require.Nil(t, state.floor)
	view, err := validateSuppliedRepositoryView(f.currentView(), store.binding, store.limits, false)
	require.NoError(t, err)
	validated, err := validateFinalizationObservation(repositoryViewToObservation(view), store.binding, store.limits)
	require.NoError(t, err)
	trace, err := store.resolveTrace(ctx, store.db, validated, state.floor, StageFinalize)
	require.NoError(t, err)
	prospective := buildFloor(store.databaseID, store.binding, validated, state, trace, ModeFirstUse)
	encodedFloor, err := encodeFloor(prospective)
	require.NoError(t, err)
	require.Greater(t, len(encodedFloor), 65536)

	tx, err := store.db.TestConn().BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = store.acceptFloorTx(ctx, tx, ModeFirstUse, state, validated, trace, StageFinalize, nil)
	requireErrorMetadata(t, err, ErrLimit, StageFinalize, ReasonCapacity)
	require.NoError(t, tx.Rollback())
	assertEmptyPublicationFloorState(t, store)

	reopened := reopenFileSetStore(t, store, directory, f.binding)
	loaded, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, zeroFloor(), loaded)
	assertEmptyPublicationFloorState(t, reopened)
}

func assertEmptyPublicationFloorState(t *testing.T, store *Store) {
	t.Helper()
	ctx := context.Background()
	for _, table := range []string{"accepted_records", "accepted_events", "active_floor", "retained_publications"} {
		var count int
		require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count))
		assert.Equal(t, 0, count, table)
	}
	state, err := store.readState(ctx, store.db, StageLoad)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), state.revision)
	assert.Equal(t, uint64(0), state.generation)
	assert.Nil(t, state.floor)
}

func TestFileSetCandidateRefusesEntriesThatContradictTheRecord(t *testing.T) {
	f := fileSetFixture(t)
	binding := f.binding
	limits := DefaultAttemptLimits()

	candidate := f.candidate()
	_, err := validateCandidateInput(candidate, binding, limits)
	require.NoError(t, err)

	wrongContent := f.candidate()
	wrongContent.Entries[1].Content = []byte("contradicts the record")
	_, err = validateCandidateInput(wrongContent, binding, limits)
	requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)

	missingContent := f.candidate()
	missingContent.Entries = missingContent.Entries[:2]
	_, err = validateCandidateInput(missingContent, binding, limits)
	requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)

	extraContent := f.candidate()
	extraContent.Entries = append(extraContent.Entries, extraContent.Entries[0])
	_, err = validateCandidateInput(extraContent, binding, limits)
	requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)

	packedMaterial := f.candidate()
	packedMaterial.Payloads[0] = []byte("packed payload supplied for a file-set record")
	_, err = validateCandidateInput(packedMaterial, binding, limits)
	requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)

	missingSegments := f.candidate()
	missingSegments.Segments = nil
	missingSegments.Payloads = nil
	_, err = validateCandidateInput(missingSegments, binding, limits)
	requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)

	missingSegmentOnly := f.candidate()
	missingSegmentOnly.Segments = nil
	_, err = validateCandidateInput(missingSegmentOnly, binding, limits)
	requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)

	tightened := limits
	tightened.ManagedObjects = 2
	_, err = validateCandidateInput(f.candidate(), binding, tightened)
	requireErrorMetadata(t, err, ErrLimit, StageInput, ReasonCapacity)
	assert.Contains(t, err.Error(), "file-set managed objects: 3 exceeds 2")
}

func TestFileSetEntryCapacityRefusesTheSixtyFifthEntryNamingTheLimit(t *testing.T) {
	limits := DefaultAttemptLimits()
	entries := make([]PayloadEntryReference, 0, publication.MaxSnapshotEntries+1)
	for index := range publication.MaxSnapshotEntries + 1 {
		entries = append(entries, PayloadEntryReference{
			Path: "entry.lua" + string(rune('a'+index%26)) + string(rune('a'+index/26)),
			CID:  []byte{byte(index + 1)},
			Size: 1,
		})
	}
	err := validateFileSetPayloadCustody(&FileSetPayload{Entries: entries}, limits)
	requireErrorMetadata(t, err, ErrLimit, StageInput, ReasonCapacity)
	assert.Contains(t, err.Error(), "file-set entry count: 65 exceeds 64")
	assert.Equal(t, uint32(64), limits.ManagedObjects)
}

func TestPublicationAttemptCreatePersistsExactCandidateWithAnonymousCustody(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	observation := f.observation(1)
	view := attemptView(f, observation, true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	_, statErr := os.Stat(filepath.Join(directory, payloadDirectoryName))
	require.ErrorIs(t, statErr, os.ErrNotExist)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, proposal.AttemptID, attempt.ID)
	assert.Equal(t, AttemptPrepared, attempt.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, attempt.Outcome)
	assert.Equal(t, AvailabilityAvailable, attempt.Availability)
	entries, err := os.ReadDir(filepath.Join(directory, payloadDirectoryName))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, payloadBasename(f.payload), entries[0].Name())
	info, err := entries[0].Info()
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	material, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, candidate.SnapshotRecord, material.SnapshotRecord)
	assert.Equal(t, candidate.HeadRecord, material.HeadRecord)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(material))
	assert.Equal(t, proposal.CandidateRecordCID, mustRecordCID(t, candidate.SnapshotRecord))
	active, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, attempt.ID, active.ID)
}

func TestPublicationAttemptRestartRetainsExactCandidate(t *testing.T) {
	for _, kind := range []string{"genesis", "successor"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			sourceDir := t.TempDir()
			sourcePath := filepath.Join(sourceDir, "init.lua")
			sourceA := []byte("synthetic source A with distinct packed content")
			sourceB := []byte("synthetic source B with different packed content")
			require.NoError(t, os.WriteFile(sourcePath, sourceA, 0o600))
			f.payload = packFixtureSource(t, f.payload, sourcePath)
			f.appendRecord(t, 0)
			if kind == "successor" {
				f.appendRecord(t, 1)
			}
			store, directory := newStore(t, f)
			var view SuppliedRepositoryView
			sequence := uint64(0)
			if kind == "successor" {
				floorObservation := f.observation(1)
				first, err := store.Prepare(ctx, ModeFirstUse, floorObservation, f.payload)
				require.NoError(t, err)
				_, err = store.Accept(
					ctx,
					ModeFirstUse,
					first.StateToken,
					floorObservation,
					f.payload,
					first.Confirmation,
				)
				require.NoError(t, err)
				view = attemptView(f, floorObservation, false)
				sequence = 1
			} else {
				view = attemptView(f, f.observation(1), true)
			}
			candidateA := attemptCandidate(f, sequence)
			review := attemptReview()
			proposal, err := store.PrepareAttempt(ctx, candidateA, view, review)
			require.NoError(t, err)
			attempt, err := store.CreateAttempt(
				ctx,
				proposal.StateToken,
				candidateA,
				view,
				review,
				proposal.Confirmation,
			)
			require.NoError(t, err)
			require.NoError(t, store.Close())

			require.NoError(t, os.WriteFile(sourcePath, sourceB, 0o600))
			candidateB := candidateWithPayload(
				t,
				candidateA,
				f.binding,
				packFixtureSource(t, acceptedPayload(candidateA), sourcePath),
			)
			assert.NotEqual(t, acceptedPayload(candidateA), acceptedPayload(candidateB))
			require.NoError(t, publication.VerifyPayload(acceptedPayload(candidateB), blobForCandidate(t, candidateB)))
			_, err = publication.DecodePayload(acceptedPayload(candidateB), blobForCandidate(t, candidateB))
			require.NoError(t, err)
			require.NoError(t, os.Remove(sourcePath))

			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			loaded, err := reopened.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, attempt.SnapshotRecordCID, loaded.SnapshotRecordCID)
			material, err := reopened.ReadCandidate(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, candidateA.SnapshotRecord, material.SnapshotRecord)
			assert.Equal(t, candidateA.HeadRecord, material.HeadRecord)
			assert.Equal(t, acceptedPayload(candidateA), acceptedPayload(material))
			assert.NotEqual(t, acceptedPayload(candidateB), acceptedPayload(material))
			_, err = reopened.PrepareAttempt(ctx, candidateB, view, review)
			requireErrorMetadata(t, err, ErrConsent, StageAttempt, ReasonActiveAttempt)

			uploadProposal, err := reopened.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
			require.NoError(t, err)
			upload, err := reopened.BeginUpload(
				ctx,
				attempt.ID,
				uploadProposal.StateToken,
				view,
				review,
				uploadProposal.Confirmation,
			)
			require.NoError(t, err)
			assert.Equal(t, acceptedPayload(candidateA), acceptedPayload(upload))
			submissionProposal, err := reopened.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
			require.NoError(t, err)
			submission, err := reopened.BeginSubmission(
				ctx,
				attempt.ID,
				submissionProposal.StateToken,
				view,
				review,
				submissionProposal.Confirmation,
			)
			require.NoError(t, err)
			assert.Equal(t, candidateA.SnapshotRecord, submission.SnapshotRecord)
			assert.Equal(t, candidateA.HeadRecord, submission.HeadRecord)
		})
	}
}

func TestPublicationAttemptReuseSyncPrecedesReferenceCommit(t *testing.T) {
	for _, reuse := range []string{"orphan", "registered-shared"} {
		t.Run(reuse, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			candidate := attemptCandidate(f, 0)
			view := attemptView(f, f.observation(1), true)
			review := attemptReview()
			var store *Store
			var directory string
			if reuse == "orphan" {
				directory = t.TempDir()
				require.NoError(t, os.Chmod(directory, 0o700))
				payloadDirectory := filepath.Join(directory, payloadDirectoryName)
				require.NoError(t, os.Mkdir(payloadDirectory, 0o700))
				require.NoError(
					t,
					os.WriteFile(
						filepath.Join(payloadDirectory, payloadBasename(acceptedPayload(candidate))),
						acceptedPayload(candidate),
						0o600,
					),
				)
				var err error
				store, err = Open(directory, f.binding)
				require.NoError(t, err)
			} else {
				store, directory = newStore(t, f)
				firstProposal, err := store.PrepareAttempt(ctx, candidate, view, review)
				require.NoError(t, err)
				first, err := store.CreateAttempt(
					ctx,
					firstProposal.StateToken,
					candidate,
					view,
					review,
					firstProposal.Confirmation,
				)
				require.NoError(t, err)
				abandon, err := store.PrepareAbandon(ctx, first.ID, nil)
				require.NoError(t, err)
				_, err = store.AbandonAttempt(ctx, first.ID, abandon.StateToken, nil, abandon.Confirmation)
				require.NoError(t, err)
				candidate = candidateWithPublicationID(t, candidate, [16]byte{0x55})
			}
			t.Cleanup(func() { _ = store.Close() })
			sentinel := filepath.Join(directory, "sync-sentinel")
			sentinelBytes := []byte("unchanged custody sync sentinel")
			require.NoError(t, os.WriteFile(sentinel, sentinelBytes, 0o600))
			proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
			require.NoError(t, err)

			var syncOrder []string
			originalSync := store.custodyOps.sync
			store.custodyOps.sync = func(fd int) error {
				var stat unix.Stat_t
				if err := unix.Fstat(fd, &stat); err != nil {
					return err
				}
				var kind string
				switch stat.Mode & unix.S_IFMT {
				case unix.S_IFREG:
					kind = "file"
				case unix.S_IFDIR:
					var root unix.Stat_t
					if err := unix.Fstat(store.db.RootFD(), &root); err != nil {
						return err
					}
					if stat.Dev == root.Dev && stat.Ino == root.Ino {
						kind = "root"
					} else if store.payloadFD >= 0 {
						var payload unix.Stat_t
						if err := unix.Fstat(store.payloadFD, &payload); err != nil {
							return err
						}
						if stat.Dev != payload.Dev || stat.Ino != payload.Ino {
							return errors.New("unexpected sync directory")
						}
						kind = "payload-directory"
					} else {
						return errors.New("unexpected sync directory")
					}
				default:
					return errors.New("unexpected sync object")
				}
				syncOrder = append(syncOrder, kind)
				return originalSync(fd)
			}
			commitSeen := false
			store.commitTransaction = func(tx *sql.Tx) error {
				orderOK := assert.GreaterOrEqual(
					t,
					len(syncOrder),
					3,
					"file, payload-directory, and root fsyncs must precede reference commit",
				)
				if orderOK {
					orderOK = assert.Equal(
						t,
						[]string{"file", "payload-directory", "root"},
						syncOrder[:3],
						"custody fsync order must precede reference commit",
					)
				}
				var refs int
				refErr := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", proposal.AttemptID[:]).
					Scan(&refs)
				refsOK := assert.NoError(t, refErr) &&
					assert.Equal(t, 1, refs, "attempt reference must be in the transaction before commit")
				if !orderOK || !refsOK {
					rollbackErr := tx.Rollback()
					require.NoError(t, rollbackErr)
					return errors.New("custody sync ordering assertion failed")
				}
				commitSeen = true
				return tx.Commit()
			}
			attempt, err := store.CreateAttempt(
				ctx,
				proposal.StateToken,
				candidate,
				view,
				review,
				proposal.Confirmation,
			)
			require.NoError(t, err)
			assert.True(t, commitSeen)
			require.GreaterOrEqual(t, len(syncOrder), 4)
			assert.Equal(t, []string{"file", "payload-directory", "root"}, syncOrder[:3])
			assert.Equal(t, proposal.AttemptID, attempt.ID)
			payload, err := os.ReadFile(
				filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate))),
			)
			require.NoError(t, err)
			assert.Equal(t, acceptedPayload(candidate), payload)
			afterSentinel, err := os.ReadFile(sentinel)
			require.NoError(t, err)
			assert.Equal(t, sentinelBytes, afterSentinel)
		})
	}
}

func TestPublicationAttemptAnonymousCustodyFaultPlacement(t *testing.T) {
	faults := []struct {
		name      string
		postlink  bool
		configure func(*Store, custodyOperations)
	}{
		{"open-unsupported", false, func(store *Store, _ custodyOperations) {
			store.custodyOps.openTemp = func(int, uint32) (int, error) { return -1, unix.EOPNOTSUPP }
		}},
		{"open-error", false, func(store *Store, _ custodyOperations) {
			store.custodyOps.openTemp = func(int, uint32) (int, error) { return -1, unix.EIO }
		}},
		{"zero-progress-write", false, func(store *Store, _ custodyOperations) {
			store.custodyOps.write = func(int, []byte) (int, error) { return 0, nil }
		}},
		{"file-sync", false, nil},
		{"linked-file-sync", true, nil},
		{"payload-directory-sync", true, nil},
		{"root-sync", true, nil},
	}
	for _, fault := range faults {
		t.Run(fault.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, directory := newStore(t, f)
			t.Cleanup(func() { _ = store.Close() })
			candidate := attemptCandidate(f, 0)
			view := attemptView(f, f.observation(1), true)
			review := attemptReview()
			proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
			require.NoError(t, err)
			payloadDirectory := filepath.Join(directory, payloadDirectoryName)
			beforeRows := readAttemptLogicalRows(t, store)
			sentinel := filepath.Join(directory, "sync-sentinel")
			sentinelBytes := []byte("unchanged custody fault sentinel")
			require.NoError(t, os.WriteFile(sentinel, sentinelBytes, 0o600))
			original := store.custodyOps
			if fault.configure != nil {
				fault.configure(store, original)
			} else {
				regularSyncs := 0
				payloadDirectorySynced := false
				store.custodyOps.sync = func(fd int) error {
					var stat unix.Stat_t
					if err := unix.Fstat(fd, &stat); err != nil {
						return err
					}
					switch stat.Mode & unix.S_IFMT {
					case unix.S_IFREG:
						regularSyncs++
						if fault.name == "file-sync" && regularSyncs == 1 ||
							fault.name == "linked-file-sync" && regularSyncs == 2 {
							return unix.EIO
						}
					case unix.S_IFDIR:
						var root unix.Stat_t
						if err := unix.Fstat(store.db.RootFD(), &root); err != nil {
							return err
						}
						if stat.Dev == root.Dev && stat.Ino == root.Ino {
							if fault.name == "root-sync" && payloadDirectorySynced {
								return unix.EIO
							}
						} else if store.payloadFD >= 0 {
							var payload unix.Stat_t
							if err := unix.Fstat(store.payloadFD, &payload); err != nil {
								return err
							}
							if stat.Dev != payload.Dev || stat.Ino != payload.Ino {
								return errors.New("unexpected sync directory")
							}
							if fault.name == "payload-directory-sync" {
								return unix.EIO
							}
							if err := original.sync(fd); err != nil {
								return err
							}
							payloadDirectorySynced = true
							return nil
						} else {
							return errors.New("unexpected sync directory")
						}
					default:
						return errors.New("unexpected sync object")
					}
					return original.sync(fd)
				}
			}
			result, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
			requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonIO)
			assert.Equal(t, Attempt{}, result)
			assert.Equal(t, beforeRows, readAttemptLogicalRows(t, store))
			entries, err := os.ReadDir(payloadDirectory)
			require.NoError(t, err)
			payloadPath := filepath.Join(payloadDirectory, payloadBasename(acceptedPayload(candidate)))
			if fault.postlink {
				require.Len(t, entries, 1)
				assert.Equal(t, payloadBasename(acceptedPayload(candidate)), entries[0].Name())
				payloadBytes, readErr := os.ReadFile(payloadPath)
				require.NoError(t, readErr)
				assert.Equal(t, acceptedPayload(candidate), payloadBytes)
				require.NoError(t, publication.VerifyPayload(payloadBytes, blobForCandidate(t, candidate)))
			} else {
				assert.Empty(t, entries)
				_, statErr := os.Lstat(payloadPath)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
			afterSentinel, err := os.ReadFile(sentinel)
			require.NoError(t, err)
			assert.Equal(t, sentinelBytes, afterSentinel)
			var attempts, objects, refs int
			require.NoError(
				t,
				store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts").Scan(&attempts),
			)
			require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&objects))
			require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs").Scan(&refs))
			assert.Zero(t, attempts)
			assert.Zero(t, objects)
			assert.Zero(t, refs)
		})
	}
}

func TestPublicationAttemptReuseSyncsFilePayloadDirectoryAndRootBeforeReference(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	calls := 0
	originalSync := store.custodyOps.sync
	store.custodyOps.sync = func(fd int) error {
		calls++
		if calls == 3 {
			return errors.New("sync canary")
		}
		return originalSync(fd)
	}
	_, err = store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonIO)
	entries, err := os.ReadDir(filepath.Join(directory, payloadDirectoryName))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, payloadBasename(acceptedPayload(candidate)), entries[0].Name())

	var syncOrder []string
	store.custodyOps.sync = func(fd int) error {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return err
		}
		switch stat.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			syncOrder = append(syncOrder, "file")
		case unix.S_IFDIR:
			if stat.Ino == rootInode(t, store.db.RootFD()) {
				syncOrder = append(syncOrder, "root")
			} else {
				syncOrder = append(syncOrder, "payload-directory")
			}
		default:
			return errors.New("unexpected sync object")
		}
		return originalSync(fd)
	}
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, proposal.AttemptID, attempt.ID)
	require.GreaterOrEqual(t, len(syncOrder), 4)
	assert.Equal(t, []string{"file", "payload-directory", "root"}, syncOrder[:3])

	abandon, err := store.PrepareAbandon(ctx, attempt.ID, nil)
	require.NoError(t, err)
	_, err = store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, nil, abandon.Confirmation)
	require.NoError(t, err)
	shared := candidateWithPublicationID(t, candidate, [16]byte{0x54})
	sharedCID, err := publication.RecordCID(shared.SnapshotRecord)
	require.NoError(t, err)
	assert.NotEqual(t, attempt.SnapshotRecordCID, sharedCID)
	sharedRecord, err := publication.DecodeSnapshot(shared.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, testBlobCID(attempt), testBlob(sharedRecord).CID)
	sharedView := view
	sharedProposal, err := store.PrepareAttempt(ctx, shared, sharedView, review)
	require.NoError(t, err)
	syncOrder = nil
	sharedAttempt, err := store.CreateAttempt(
		ctx,
		sharedProposal.StateToken,
		shared,
		sharedView,
		review,
		sharedProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, candidate.SnapshotKey, sharedAttempt.SnapshotKey)
	require.GreaterOrEqual(t, len(syncOrder), 4)
	assert.Equal(t, []string{"file", "payload-directory", "root"}, syncOrder[:3])
}

func TestPublicationAttemptPostlinkDatabaseAbortLeavesReusableCompleteOrphan(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"CREATE TEMP TRIGGER abort_attempt_insert BEFORE INSERT ON main.publication_attempts BEGIN SELECT RAISE(ABORT,'attempt-row-canary'); END",
	)
	require.NoError(t, err)
	_, err = store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageAttempt, ReasonIO)
	assert.NotContains(t, err.Error(), "attempt-row-canary")
	entries, err := os.ReadDir(filepath.Join(directory, payloadDirectoryName))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, payloadBasename(acceptedPayload(candidate)), entries[0].Name())
	var attempts, objects int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts").Scan(&attempts))
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&objects))
	assert.Equal(t, 0, attempts)
	assert.Equal(t, 0, objects)
	_, err = store.db.ExecContext(ctx, "DROP TRIGGER abort_attempt_insert")
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, proposal.AttemptID, attempt.ID)
	var registered int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&registered))
	assert.Equal(t, 1, registered)
}

func TestPublicationAttemptPrelinkFaultsLeaveNoNamedPartialFile(t *testing.T) {
	for _, fault := range []string{"short-write", "no-space", "file-sync", "link", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, directory := newStore(t, f)
			defer store.Close()
			candidate := attemptCandidate(f, 0)
			view := attemptView(f, f.observation(1), true)
			review := attemptReview()
			proposal, err := store.PrepareAttempt(context.Background(), candidate, view, review)
			require.NoError(t, err)
			original := store.custodyOps
			switch fault {
			case "short-write":
				writes := 0
				store.custodyOps.write = func(fd int, data []byte) (int, error) {
					writes++
					if writes == 1 {
						return original.write(fd, data[:len(data)/2])
					}
					return 0, unix.EIO
				}
			case "no-space":
				store.custodyOps.write = func(int, []byte) (int, error) { return 0, unix.ENOSPC }
			case "file-sync":
				store.custodyOps.sync = func(fd int) error {
					var stat unix.Stat_t
					if err := unix.Fstat(fd, &stat); err != nil {
						return err
					}
					if stat.Mode&unix.S_IFMT == unix.S_IFREG {
						return unix.EIO
					}
					return original.sync(fd)
				}
			case "link":
				store.custodyOps.link = func(int, int, string) error { return unix.EOPNOTSUPP }
			case "cancel":
				writes := 0
				store.custodyOps.write = func(fd int, data []byte) (int, error) {
					writes++
					if writes == 1 {
						written, err := original.write(fd, data[:len(data)/2])
						cancel()
						return written, err
					}
					return original.write(fd, data)
				}
			}
			_, err = store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
			require.Error(t, err)
			entries, readErr := os.ReadDir(filepath.Join(directory, payloadDirectoryName))
			require.NoError(t, readErr)
			assert.Empty(t, entries)
			var rows int
			require.NoError(
				t,
				store.db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM publication_attempts").
					Scan(&rows),
			)
			assert.Equal(t, 0, rows)
		})
	}
}

func TestPublicationAttemptProcessExitBeforeLinkLeavesNoNamedCandidate(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	require.NoError(t, store.Close())
	command := exec.Command(os.Args[0], "-test.run=^TestPublicationAttemptExitBeforeLinkHelper$", "-test.count=1")
	command.Env = append(os.Environ(), "PUBLICATION_ATTEMPT_EXIT_DIR="+directory)
	err := command.Run()
	var exitError *exec.ExitError
	require.ErrorAs(t, err, &exitError)
	assert.Equal(t, 73, exitError.ExitCode())
	entries, err := os.ReadDir(filepath.Join(directory, payloadDirectoryName))
	require.NoError(t, err)
	assert.Empty(t, entries)
	check, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer check.Close()
	var attempts, objects int
	require.NoError(
		t,
		check.db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM publication_attempts").Scan(&attempts),
	)
	require.NoError(
		t,
		check.db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM payload_objects").Scan(&objects),
	)
	assert.Equal(t, 0, attempts)
	assert.Equal(t, 0, objects)
}

func TestPublicationAttemptExitBeforeLinkHelper(t *testing.T) {
	directory := os.Getenv("PUBLICATION_ATTEMPT_EXIT_DIR")
	if directory == "" {
		return
	}
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(context.Background(), candidate, view, review)
	require.NoError(t, err)
	normalSync := store.custodyOps.sync
	store.custodyOps.sync = func(fd int) error {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return err
		}
		if stat.Mode&unix.S_IFMT == unix.S_IFREG {
			os.Exit(73)
		}
		return normalSync(fd)
	}
	_, err = store.CreateAttempt(
		context.Background(),
		proposal.StateToken,
		candidate,
		view,
		review,
		proposal.Confirmation,
	)
	require.Error(t, err)
}

func TestPublicationAttemptNewFilesRespectPrivateModesUnderRestrictiveUmask(t *testing.T) {
	command := exec.Command(os.Args[0], "-test.run=^TestPublicationAttemptUmaskHelper$", "-test.count=1")
	command.Env = append(os.Environ(), "PUBLICATION_ATTEMPT_UMASK_HELPER=1")
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
}

func TestPublicationAttemptUmaskHelper(t *testing.T) {
	if os.Getenv("PUBLICATION_ATTEMPT_UMASK_HELPER") != "1" {
		return
	}
	baseDirectory := t.TempDir()
	old := syscall.Umask(0o277)
	defer syscall.Umask(old)
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	directory := filepath.Join(baseDirectory, "state")
	require.NoError(t, os.Mkdir(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(context.Background(), candidate, view, review)
	require.NoError(t, err)
	_, err = store.CreateAttempt(
		context.Background(),
		proposal.StateToken,
		candidate,
		view,
		review,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	for _, path := range []string{filepath.Join(directory, "publication.db"), filepath.Join(directory, payloadDirectoryName), filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))} {
		info, err := os.Lstat(path)
		require.NoError(t, err)
		if info.IsDir() {
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		} else {
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
	}
}

func TestPublicationAttemptRejectsUnsafePayloadObjectsWithoutRepair(t *testing.T) {
	for _, damage := range []string{"fifo", "directory", "hardlink", "mode", "special-mode"} {
		t.Run(damage, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, directory := newStore(t, f)
			candidate := attemptCandidate(f, 0)
			view := attemptView(f, f.observation(1), true)
			review := attemptReview()
			proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
			require.NoError(t, err)
			attempt, err := store.CreateAttempt(
				ctx,
				proposal.StateToken,
				candidate,
				view,
				review,
				proposal.Confirmation,
			)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			path := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
			sentinel := filepath.Join(directory, "sentinel")
			switch damage {
			case "fifo":
				require.NoError(t, os.Remove(path))
				require.NoError(t, syscall.Mkfifo(path, 0o600))
			case "directory":
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Mkdir(path, 0o700))
			case "hardlink":
				require.NoError(t, os.Link(path, sentinel))
			case "mode":
				require.NoError(t, os.Chmod(path, 0o644))
			case "special-mode":
				require.NoError(t, os.Chmod(path, os.ModeSetuid|0o600))
			}
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			_, err = reopened.ReadCandidate(ctx, attempt.ID)
			requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateUnsafe)
			if damage == "mode" || damage == "special-mode" {
				info, statErr := os.Stat(path)
				require.NoError(t, statErr)
				if damage == "mode" {
					assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
				} else {
					assert.NotZero(t, info.Mode()&os.ModeSetuid)
				}
			}
		})
	}
}

func packFixtureSource(t *testing.T, packed []byte, sourcePath string) []byte {
	t.Helper()
	content, err := os.ReadFile(sourcePath)
	require.NoError(t, err)
	return packFixtureContent(t, packed, content)
}

func packFixtureContent(t *testing.T, payload, content []byte) []byte {
	t.Helper()
	snapshot, err := packed.UnpackPayload(payload)
	require.NoError(t, err)
	require.NotEmpty(t, snapshot.Entries)
	require.NotNil(t, snapshot.Entries[0].File)
	snapshot.Entries[0].File.Content = bytes.Clone(content)
	blob, err := packed.Pack(snapshot)
	require.NoError(t, err)
	return bytes.Clone(blob.Payload)
}

func candidateWithPayload(t *testing.T, candidate CandidateInput, binding Binding, payload []byte) CandidateInput {
	t.Helper()
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	blobCID, err := publication.RawPayloadCID(payload)
	require.NoError(t, err)
	record.Segments = []publication.SnapshotSegment{{
		Target: record.Segments[0].Target, Form: publication.SegmentFormPacked,
		Blob: publication.BlobReference{
			CID:      blobCID,
			Size:     uint64(len(payload)),
			MIMEType: publication.SnapshotBlobMIMEType,
		},
	}}
	snapshotRaw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	snapshotCID, err := publication.RecordCID(snapshotRaw)
	require.NoError(t, err)
	headRaw, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          binding.Vault,
			PublicationSeq: record.PublicationSeq,
			SnapshotCID:    snapshotCID,
		},
	)
	require.NoError(t, err)
	segments, payloads := fixtureCandidateSegments(snapshotRaw, payload)
	return CandidateInput{
		SnapshotKey:    candidate.SnapshotKey,
		SnapshotRecord: snapshotRaw,
		HeadRecord:     headRaw,
		Segments:       segments,
		Payloads:       payloads,
	}
}

func candidateWithPublicationID(t *testing.T, candidate CandidateInput, id [16]byte) CandidateInput {
	t.Helper()
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	record.PublicationID = id
	snapshotRaw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	snapshotCID, err := publication.RecordCID(snapshotRaw)
	require.NoError(t, err)
	headRaw, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          record.Vault,
			PublicationSeq: record.PublicationSeq,
			SnapshotCID:    snapshotCID,
		},
	)
	require.NoError(t, err)
	segments, payloads := fixtureCandidateSegments(snapshotRaw, candidatePackedPayload(candidate))
	return CandidateInput{
		SnapshotKey:    candidate.SnapshotKey,
		SnapshotRecord: snapshotRaw,
		HeadRecord:     headRaw,
		Segments:       segments,
		Payloads:       payloads,
	}
}

func blobForCandidate(t *testing.T, candidate CandidateInput) publication.BlobReference {
	t.Helper()
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	return testBlob(record)
}

func rootInode(t *testing.T, fd int) uint64 {
	t.Helper()
	var stat unix.Stat_t
	require.NoError(t, unix.Fstat(fd, &stat))
	return stat.Ino
}

func mustRecordCID(t *testing.T, raw []byte) []byte {
	t.Helper()
	cid, err := publication.RecordCID(raw)
	require.NoError(t, err)
	return cid
}

const (
	layoutBindingDID      = "did:plc:abcdefghijklmnopqrstuvwx"
	layoutBindingVaultB64 = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	layoutBindingProfile  = "systems.lamb.dottie.vaultSnapshotV2+systems.lamb.dottie.vaultHeadV2;schemaVersion=2"
)

func layoutBinding() Binding {
	binding := Binding{
		AccountDID: layoutBindingDID,
		Backend:    BackendPublicRepo,
		Repository: "at://" + layoutBindingDID,
		Vault:      [32]byte{0x01},
	}
	return binding
}

func TestReadBindingAcceptsLegacyFiveFieldRowAndRejectsCorruptLayout(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	binding := layoutBinding()
	store, err := Open(directory, binding)
	require.NoError(t, err)
	legacy := []byte(`{"accountDid":"` + layoutBindingDID + `","backend":"public-repo","repository":"at://` +
		layoutBindingDID + `","vault":"` + layoutBindingVaultB64 + `","profile":"` + layoutBindingProfile + `"}`)
	_, err = store.db.ExecContext(context.Background(), "UPDATE store_meta SET value=? WHERE key='binding'", legacy)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	read, err := ReadBinding(directory)
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutOriginal, read.KeyLayout)
	assert.Equal(t, binding.Vault, read.Vault)

	store, err = Open(directory, binding)
	require.NoError(t, err)
	corrupt := []byte(
		strings.Replace(
			string(legacy),
			`"profile":"`+layoutBindingProfile+`"`,
			`"profile":"`+layoutBindingProfile+`","layout":"future"`,
			1,
		),
	)
	_, err = store.db.ExecContext(context.Background(), "UPDATE store_meta SET value=? WHERE key='binding'", corrupt)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	_, err = ReadBinding(directory)
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonSchema)
}

func TestOpenAndInspectKeepBindingKeyLayoutIdentity(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	extra := layoutBinding()
	extra.KeyLayout = publication.KeyLayoutExtra
	store, err := Open(directory, extra)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	read, err := ReadBinding(directory)
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutExtra, read.KeyLayout)

	original := layoutBinding()
	_, err = Open(directory, original)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	_, err = Inspect(context.Background(), directory, original)
	requireErrorMetadata(t, err, ErrInvalid, StageInspect, ReasonBinding)

	store, err = Open(directory, extra)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func TestReadBindingDirectoriesReportsThePersistedKeyLayout(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(root, 0o700))
	require.NoError(t, os.Chmod(root, 0o700))
	original := layoutBinding()
	extra := original
	extra.Vault = [32]byte{0x02}
	extra.KeyLayout = publication.KeyLayoutExtra
	namedOriginal := original
	namedOriginal.Vault = [32]byte{0x04}
	createBindingDirectory(t, root, original)
	createBindingDirectory(t, root+"/"+hex.EncodeToString(extra.Vault[:]), extra)
	createBindingDirectory(t, root+"/"+hex.EncodeToString(namedOriginal.Vault[:]), namedOriginal)

	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 3)
	assert.Equal(t, publication.KeyLayoutOriginal, directories[0].Binding.KeyLayout)
	assert.Equal(t, publication.KeyLayoutExtra, directories[1].Binding.KeyLayout)
	assert.Equal(t, extra.Vault, directories[1].Binding.Vault)
	assert.Equal(t, publication.KeyLayoutOriginal, directories[2].Binding.KeyLayout)
	assert.Equal(t, namedOriginal.Vault, directories[2].Binding.Vault)
}

func TestBindingKeyLayoutSpacesIsOriginalOnly(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	original := Binding{
		AccountDID: layoutBindingDID,
		Backend:    BackendSpaces,
		Repository: "at://" + layoutBindingDID + "/systems.lamb.dottie.vaultSnapshotV2/self",
		Vault:      [32]byte{0x03},
	}
	store, err := Open(directory, original)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	read, err := ReadBinding(directory)
	require.NoError(t, err)
	assert.Equal(t, original, read)

	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	_, err = Open(directory, extra)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	_, err = Inspect(context.Background(), directory, extra)
	requireErrorMetadata(t, err, ErrInvalid, StageInspect, ReasonBinding)
}

func TestReadBindingRejectsNonCanonicalLayoutFields(t *testing.T) {
	extra := layoutBinding()
	extra.KeyLayout = publication.KeyLayoutExtra
	encoded, err := encodeBinding(extra)
	require.NoError(t, err)
	tests := map[string][]byte{
		"empty": []byte(strings.Replace(string(encoded), `"layout":"extra"`, `"layout":""`, 1)),
		"null":  []byte(strings.Replace(string(encoded), `"layout":"extra"`, `"layout":null`, 1)),
		"duplicate": []byte(
			strings.Replace(string(encoded), `"layout":"extra"`, `"layout":"extra","layout":"extra"`, 1),
		),
		"reordered": []byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`","layout":"extra"`,
				`"layout":"extra","profile":"`+layoutBindingProfile+`"`,
				1,
			),
		),
	}
	for name, corrupt := range tests {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			require.NoError(t, os.MkdirAll(directory, 0o700))
			require.NoError(t, os.Chmod(directory, 0o700))
			store, err := Open(directory, extra)
			require.NoError(t, err)
			_, err = store.db.ExecContext(
				context.Background(),
				"UPDATE store_meta SET value=? WHERE key='binding'",
				corrupt,
			)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			_, err = ReadBinding(directory)
			requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonSchema)
		})
	}
}

func requireErrorMetadata(t *testing.T, err error, class error, stage Stage, reason Reason) {
	t.Helper()
	require.Error(t, err)
	var stateError *Error
	require.ErrorAs(t, err, &stateError)
	require.Equal(t, class, stateError.Class())
	require.Equal(t, stage, stateError.Stage())
	require.Equal(t, reason, stateError.Reason())
}
