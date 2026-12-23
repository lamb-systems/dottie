package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
)

func TestPublicationReadAcceptedMaterialRepinSameBytesRequiresCurrentRevisionOwner(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	require.Len(t, f.blocks, 2)
	store, _ := newStore(t, f)
	defer store.Close()

	candidate := attemptCandidate(f, 0)
	attempt, finalized := acceptedMaterialRevisionFinalizeGenesis(t, store, f, candidate)
	initialFloor := finalized.Floor
	initialMaterial, err := store.ReadAcceptedMaterial(ctx, f.binding, initialFloor)
	require.NoError(t, err)
	require.Equal(t, initialFloor, initialMaterial.Floor)
	assert.Equal(t, candidate.SnapshotRecord, initialMaterial.SnapshotRecord)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(initialMaterial))

	advanceObservation := f.observation(2)
	advanceProposal, err := store.Prepare(ctx, ModeAdvance, advanceObservation, f.payload)
	require.NoError(t, err)
	advanceFloor, err := store.Accept(
		ctx,
		ModeAdvance,
		advanceProposal.StateToken,
		advanceObservation,
		f.payload,
		[32]byte{},
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), advanceFloor.Sequence)
	assert.Equal(t, initialFloor.Revision+1, advanceFloor.Revision)
	assert.Equal(t, initialFloor.Generation, advanceFloor.Generation)
	assert.NotEqual(t, initialFloor.RecordCID, advanceFloor.RecordCID)

	replacementObservation := f.observation(1)
	require.Len(t, replacementObservation.Snapshots, 1)
	replacementProposal, err := store.Prepare(ctx, ModeReplaceFloor, replacementObservation, f.payload)
	require.NoError(t, err)
	require.Equal(t, ReasonRollback, replacementProposal.Reason)
	replacementFloor, err := store.Accept(
		ctx,
		ModeReplaceFloor,
		replacementProposal.StateToken,
		replacementObservation,
		f.payload,
		replacementProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), replacementFloor.Sequence)
	assert.Equal(t, initialFloor.Revision+2, replacementFloor.Revision)
	assert.Equal(t, initialFloor.Generation+1, replacementFloor.Generation)
	assert.Equal(t, initialFloor.DatabaseID, replacementFloor.DatabaseID)
	assert.Equal(t, candidate.HeadRecord, replacementFloor.Head)
	assert.Equal(t, initialFloor.Head, replacementFloor.Head)
	assert.Equal(t, initialFloor.RecordCID, replacementFloor.RecordCID)
	assert.Equal(t, testBlobCID(initialFloor), testBlobCID(replacementFloor))
	assert.Equal(t, testBlobSize(initialFloor), testBlobSize(replacementFloor))
	assert.Equal(t, candidate.SnapshotRecord, f.blocks[0].Raw)
	assert.Equal(t, candidate.SnapshotRecord, replacementObservation.Snapshots[0].Raw)
	assert.Equal(t, candidate.HeadRecord, replacementObservation.Head)
	assert.NotEqual(t, initialFloor.Revision, replacementFloor.Revision)
	assert.NotEqual(t, initialFloor.Generation, replacementFloor.Generation)

	loadedFloor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, replacementFloor, loadedFloor)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	assert.False(t, history.HasMore)
	require.Len(t, history.Events, 3)
	latest := history.Events[2]
	assert.Equal(t, replacementFloor, latest.NewFloor)
	var currentRecord []byte
	for _, evidence := range history.Records {
		if evidence.Reference.Key == replacementFloor.SnapshotKey &&
			bytes.Equal(evidence.Reference.CID, replacementFloor.RecordCID) &&
			evidence.Reference.Sequence == replacementFloor.Sequence {
			currentRecord = bytes.Clone(evidence.Raw)
		}
	}
	require.NotEmpty(t, currentRecord)
	assert.Equal(t, candidate.SnapshotRecord, currentRecord)
	var retainedRevision int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT accepted_revision FROM retained_publications WHERE attempt_id=?", attempt.ID[:]).
			Scan(&retainedRevision),
	)
	assert.Equal(t, int64(initialFloor.Revision), retainedRevision)
	var currentOwnerCount int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications WHERE accepted_revision=?", int64(loadedFloor.Revision)).
			Scan(&currentOwnerCount),
	)
	assert.Zero(t, currentOwnerCount)

	before := readAcceptedMaterialRevisionOwnedState(t, store, attempt.ID)
	beforeRows := readAttemptLogicalRows(t, store)
	material, err := store.ReadAcceptedMaterial(ctx, f.binding, loadedFloor)
	assert.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialNotRetained)
	after := readAcceptedMaterialRevisionOwnedState(t, store, attempt.ID)
	assert.Equal(t, before, after)
	assert.Equal(t, beforeRows, readAttemptLogicalRows(t, store))
	assert.Equal(t, candidate.SnapshotRecord, after.Candidate.SnapshotRecord)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(after.Candidate))
}

func TestPublicationReadAcceptedMaterialRecreatedStoreRequiresOwnDatabaseFloor(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	require.Len(t, f.blocks, 1)

	storeA, _ := newStore(t, f)
	defer storeA.Close()
	candidateA := attemptCandidate(f, 0)
	attemptA, finalizedA := acceptedMaterialRevisionFinalizeGenesis(t, storeA, f, candidateA)

	storeB, _ := newStore(t, f)
	defer storeB.Close()
	candidateB := attemptCandidate(f, 0)
	attemptB, finalizedB := acceptedMaterialRevisionFinalizeGenesis(t, storeB, f, candidateB)

	assert.Equal(t, f.binding, finalizedA.Floor.Binding)
	assert.Equal(t, f.binding, finalizedB.Floor.Binding)
	assert.Equal(t, finalizedA.Floor.Sequence, finalizedB.Floor.Sequence)
	assert.Equal(t, finalizedA.Floor.Head, finalizedB.Floor.Head)
	assert.Equal(t, finalizedA.Floor.RecordCID, finalizedB.Floor.RecordCID)
	assert.Equal(t, testBlobCID(finalizedA.Floor), testBlobCID(finalizedB.Floor))
	assert.Equal(t, testBlobSize(finalizedA.Floor), testBlobSize(finalizedB.Floor))
	assert.Equal(t, candidateA.SnapshotRecord, candidateB.SnapshotRecord)
	assert.Equal(t, acceptedPayload(candidateA), acceptedPayload(candidateB))
	assert.NotEqual(t, [32]byte{}, finalizedA.Floor.DatabaseID)
	assert.NotEqual(t, [32]byte{}, finalizedB.Floor.DatabaseID)
	assert.NotEqual(t, finalizedA.Floor.DatabaseID, finalizedB.Floor.DatabaseID)

	before := readAcceptedMaterialRevisionOwnedState(t, storeB, attemptB.ID)
	beforeRows := readAttemptLogicalRows(t, storeB)
	material, err := storeB.ReadAcceptedMaterial(ctx, f.binding, finalizedA.Floor)
	assert.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrContinuity, StageReadAcceptedMaterial, ReasonStale)
	after := readAcceptedMaterialRevisionOwnedState(t, storeB, attemptB.ID)
	assert.Equal(t, before, after)
	assert.Equal(t, beforeRows, readAttemptLogicalRows(t, storeB))

	loadedFloor, present, err := storeB.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, finalizedB.Floor, loadedFloor)
	beforePositive := readAcceptedMaterialRevisionOwnedState(t, storeB, attemptB.ID)
	beforePositiveRows := readAttemptLogicalRows(t, storeB)
	material, err = storeB.ReadAcceptedMaterial(ctx, f.binding, loadedFloor)
	require.NoError(t, err)
	require.Equal(t, finalizedB.Floor, material.Floor)
	assert.Equal(t, candidateB.SnapshotRecord, material.SnapshotRecord)
	assert.Equal(t, acceptedPayload(candidateB), acceptedPayload(material))
	afterPositive := readAcceptedMaterialRevisionOwnedState(t, storeB, attemptB.ID)
	assert.Equal(t, beforePositive, afterPositive)
	assert.Equal(t, beforePositiveRows, readAttemptLogicalRows(t, storeB))
	assert.Equal(t, candidateB.SnapshotRecord, afterPositive.Candidate.SnapshotRecord)
	assert.Equal(t, acceptedPayload(candidateB), acceptedPayload(afterPositive.Candidate))

	attemptAState, err := storeA.LoadAttempt(ctx, attemptA.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredSuccess, attemptAState.Lifecycle)
}

func TestPublicationReadAcceptedMaterialIgnoresAbandonedCandidateBytes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	require.Len(t, f.blocks, 1)
	store, directory := newStore(t, f)
	defer store.Close()

	candidate := attemptCandidate(f, 0)
	observation := f.observation(1)
	empty := attemptView(f, observation, true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, empty, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, empty, review, proposal.Confirmation)
	require.NoError(t, err)
	beforeAbandon, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, candidate.SnapshotRecord, beforeAbandon.SnapshotRecord)
	assert.Equal(t, candidate.HeadRecord, beforeAbandon.HeadRecord)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(beforeAbandon))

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
	active, activePresent, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, activePresent)
	assert.Equal(t, Attempt{}, active)
	var attemptReferences int
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", attempt.ID[:]).
			Scan(&attemptReferences),
	)
	assert.Zero(t, attemptReferences)

	catalogBeforeAccept := readAcceptedMaterialAbandonedObject(t, store, directory, candidate, attempt.ID)
	assert.Equal(t, acceptedPayload(candidate), catalogBeforeAccept.Payload)
	assert.Zero(t, catalogBeforeAccept.AttemptRefs)
	assert.Zero(t, catalogBeforeAccept.RetainedByBlob)
	candidateSnapshot, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, testBlob(candidateSnapshot).CID, catalogBeforeAccept.CID)
	assert.Equal(t, int64(testBlob(candidateSnapshot).Size), catalogBeforeAccept.Size)

	abandonedCandidate, err := store.ReadCandidate(ctx, attempt.ID)
	assert.Equal(t, CandidateMaterial{}, abandonedCandidate)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateMissing)

	require.Len(t, observation.Snapshots, 1)
	assert.Equal(t, candidate.SnapshotRecord, observation.Snapshots[0].Raw)
	assert.Equal(t, candidate.HeadRecord, observation.Head)
	positionProposal, err := store.Prepare(ctx, ModeFirstUse, observation, f.payload)
	require.NoError(t, err)
	acceptedFloor, err := store.Accept(
		ctx,
		ModeFirstUse,
		positionProposal.StateToken,
		observation,
		f.payload,
		positionProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), acceptedFloor.Sequence)
	assert.Equal(t, candidateSnapshot.PublicationID, acceptedFloor.PublicationID)
	candidateRecordCID, err := publication.RecordCID(candidate.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, candidateRecordCID, acceptedFloor.RecordCID)
	assert.Equal(t, candidate.HeadRecord, acceptedFloor.Head)
	assert.Equal(t, testBlob(candidateSnapshot).CID, testBlobCID(acceptedFloor))
	assert.Equal(t, testBlob(candidateSnapshot).Size, testBlobSize(acceptedFloor))
	assert.Equal(t, candidate.SnapshotRecord, observation.Snapshots[0].Raw)
	assert.Equal(t, candidate.HeadRecord, observation.Head)

	loadedFloor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, acceptedFloor, loadedFloor)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	assert.False(t, history.HasMore)
	require.Len(t, history.Events, 1)
	assert.Equal(t, loadedFloor, history.Events[0].NewFloor)
	var acceptedRecord []byte
	for _, evidence := range history.Records {
		if evidence.Reference.Key == loadedFloor.SnapshotKey &&
			bytes.Equal(evidence.Reference.CID, loadedFloor.RecordCID) &&
			evidence.Reference.Sequence == loadedFloor.Sequence {
			acceptedRecord = bytes.Clone(evidence.Raw)
		}
	}
	require.NotEmpty(t, acceptedRecord)
	assert.Equal(t, candidate.SnapshotRecord, acceptedRecord)

	catalogBeforeRead := readAcceptedMaterialAbandonedObject(t, store, directory, candidate, attempt.ID)
	assert.Equal(t, catalogBeforeAccept, catalogBeforeRead)
	var currentOwners int
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications WHERE accepted_revision=?", int64(loadedFloor.Revision)).
			Scan(&currentOwners),
	)
	assert.Zero(t, currentOwners)
	before := readAcceptedMaterialRevisionAbandonedState(t, store, attempt.ID)
	beforeRows := readAttemptLogicalRows(t, store)
	material, err := store.ReadAcceptedMaterial(ctx, f.binding, loadedFloor)
	assert.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialNotRetained)
	after := readAcceptedMaterialRevisionAbandonedState(t, store, attempt.ID)
	assert.Equal(t, before, after)
	assert.Equal(t, beforeRows, readAttemptLogicalRows(t, store))
	catalogAfterRead := readAcceptedMaterialAbandonedObject(t, store, directory, candidate, attempt.ID)
	assert.Equal(t, catalogBeforeRead, catalogAfterRead)
	assert.Equal(t, acceptedPayload(candidate), catalogAfterRead.Payload)
}

type acceptedMaterialRevisionOwnedState struct {
	Floor          Floor
	HasFloor       bool
	History        HistoryPage
	Attempt        Attempt
	AttemptHistory AttemptPage
	Candidate      CandidateMaterial
}

func readAcceptedMaterialRevisionOwnedState(
	t *testing.T,
	store *Store,
	attemptID [16]byte,
) acceptedMaterialRevisionOwnedState {
	t.Helper()
	ctx := context.Background()
	floor, hasFloor, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, hasFloor)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, history.HasMore)
	attempt, err := store.LoadAttempt(ctx, attemptID)
	require.NoError(t, err)
	attemptHistory, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, attemptHistory.HasMore)
	require.Len(t, attemptHistory.Attempts, 1)
	require.Equal(t, attemptID, attemptHistory.Attempts[0].ID)
	candidate, err := store.ReadCandidate(ctx, attemptID)
	require.NoError(t, err)
	return acceptedMaterialRevisionOwnedState{
		Floor:          floor,
		HasFloor:       hasFloor,
		History:        history,
		Attempt:        attempt,
		AttemptHistory: attemptHistory,
		Candidate:      candidate,
	}
}

type acceptedMaterialRevisionAbandonedState struct {
	Floor          Floor
	HasFloor       bool
	History        HistoryPage
	Attempt        Attempt
	AttemptHistory AttemptPage
	Candidate      CandidateMaterial
}

func readAcceptedMaterialRevisionAbandonedState(
	t *testing.T,
	store *Store,
	attemptID [16]byte,
) acceptedMaterialRevisionAbandonedState {
	t.Helper()
	ctx := context.Background()
	floor, hasFloor, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, hasFloor)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, history.HasMore)
	attempt, err := store.LoadAttempt(ctx, attemptID)
	require.NoError(t, err)
	attemptHistory, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, attemptHistory.HasMore)
	require.Len(t, attemptHistory.Attempts, 1)
	require.Equal(t, attemptID, attemptHistory.Attempts[0].ID)
	candidate, err := store.ReadCandidate(ctx, attemptID)
	assert.Equal(t, CandidateMaterial{}, candidate)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateMissing)
	return acceptedMaterialRevisionAbandonedState{
		Floor:          floor,
		HasFloor:       hasFloor,
		History:        history,
		Attempt:        attempt,
		AttemptHistory: attemptHistory,
		Candidate:      candidate,
	}
}

func acceptedMaterialRevisionFinalizeGenesis(
	t *testing.T,
	store *Store,
	f fixture,
	candidate CandidateInput,
) (Attempt, Finalization) {
	t.Helper()
	ctx := context.Background()
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	current := attemptView(f, f.observation(1), false)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	require.Equal(t, OutcomeCurrent, resolution.Outcome)
	finalized, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	require.NoError(t, err)
	require.Equal(t, AttemptRetiredSuccess, finalized.Attempt.Lifecycle)
	require.Equal(t, OutcomeCurrent, finalized.Attempt.Outcome)
	return attempt, finalized
}

type acceptedMaterialAbandonedObject struct {
	CID            []byte
	Size           int64
	Basename       string
	Payload        []byte
	AttemptRefs    int64
	RetainedByBlob int64
}

func readAcceptedMaterialAbandonedObject(
	t *testing.T,
	store *Store,
	directory string,
	candidate CandidateInput,
	attemptID [16]byte,
) acceptedMaterialAbandonedObject {
	t.Helper()
	ctx := context.Background()
	snapshot, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	var catalogCID []byte
	var catalogSize int64
	var basename string
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT blob_cid,size,basename FROM payload_objects WHERE blob_cid=?", testBlob(snapshot).CID).
			Scan(&catalogCID, &catalogSize, &basename),
	)
	assert.Equal(t, testBlob(snapshot).CID, catalogCID)
	assert.Equal(t, int64(testBlob(snapshot).Size), catalogSize)
	wantedBasename, err := payloadBasenameFromCID(catalogCID)
	require.NoError(t, err)
	require.True(t, validPayloadBasename(basename))
	require.Equal(t, wantedBasename, basename)
	path := filepath.Join(directory, payloadDirectoryName, basename)
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	payload, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), payload)
	var attemptRefs int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", attemptID[:]).
			Scan(&attemptRefs),
	)
	var retainedByBlob int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications WHERE segments IS NOT NULL").
			Scan(&retainedByBlob),
	)
	return acceptedMaterialAbandonedObject{
		CID:            bytes.Clone(catalogCID),
		Size:           catalogSize,
		Basename:       basename,
		Payload:        bytes.Clone(payload),
		AttemptRefs:    attemptRefs,
		RetainedByBlob: retainedByBlob,
	}
}

func v4TableColumns(t *testing.T, store *Store, table string) map[string]string {
	t.Helper()
	rows, err := store.db.QueryContext(context.Background(), "PRAGMA table_info("+table+")")
	require.NoError(t, err)
	defer func() { assert.NoError(t, rows.Close()) }()
	columns := make(map[string]string)
	for rows.Next() {
		var index, notNull, primary int64
		var name, kind string
		var defaultValue any
		require.NoError(t, rows.Scan(&index, &name, &kind, &notNull, &defaultValue, &primary))
		columns[name] = kind
	}
	require.NoError(t, rows.Err())
	return columns
}

func TestV4StoreSchemaShape(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, _ := newStore(t, f)
	defer func() { assert.NoError(t, store.Close()) }()
	ctx := context.Background()

	var version int
	require.NoError(t, store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version))
	assert.Equal(t, 4, version)

	assert.Equal(t,
		map[string]string{
			"record_cid": "BLOB", "attempt_id": "BLOB", "sequence": "INTEGER",
			"segments": "BLOB", "accepted_revision": "INTEGER",
		},
		v4TableColumns(t, store, "retained_publications"),
	)
	assert.Equal(t,
		map[string]string{
			"attempt_id": "BLOB", "ordinal": "INTEGER", "blob_cid": "BLOB",
		},
		v4TableColumns(t, store, "attempt_payload_refs"),
	)
	assert.Equal(t,
		map[string]string{
			"accepted_revision": "INTEGER", "record_cid": "BLOB", "segments": "BLOB",
		},
		v4TableColumns(t, store, "accepted_material_refs"),
	)
	assert.Len(t, schema4AttemptSchemaStatements, len(attemptSchemaStatements))
	assert.NotContains(t, schema4RetainedPublicationsStatement, "file_set")
	assert.Contains(t, schema4RetainedPublicationsStatement, "segments BLOB NOT NULL")
}

func TestV4RefusesAnOlderUserVersion(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, directory := newStore(t, f)
	require.NoError(t, store.Close())

	databasePath := filepath.Join(directory, "publication.db")
	conn, err := sql.Open("sqlite", dbDSN(databasePath, false))
	require.NoError(t, err)
	_, err = conn.ExecContext(context.Background(), "PRAGMA user_version=3")
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	_, err = Open(directory, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonSchema)
}

func v4SettingsTarget() model.Target {
	return model.Target{ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion}
}

func v4EntriesTarget() model.Target {
	return model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "dotfiles", Kind: model.SelectionDirectory},
	}
}

func v4PackedTarget() model.Target {
	return model.Target{
		ID: "config", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootXDGConfig, Path: "app", Kind: model.SelectionDirectory},
	}
}

func TestFloorCarriesMixedSegments(t *testing.T) {
	settings := []publication.SnapshotSetting{{
		SchemaID: "org.gnome.desktop.interface", Path: "/org/gnome/desktop/interface/", Key: "color-scheme",
		State: model.SettingPresent, Value: &model.VariantValue{Type: "s", Text: "prefer-dark"},
	}}
	summaries := []SegmentSummary{
		{TargetID: "config", Form: PayloadFormPacked, BlobCID: []byte{0x01, 0x55, 0x12}, BlobSize: 128},
		{TargetID: "desktop", Form: PayloadFormSettings, Settings: publication.SettingsDigest(settings)},
		{TargetID: "files", Form: PayloadFormFileSet, Entries: []PayloadEntryReference{
			{Path: "init.lua", CID: []byte{0x01, 0x55, 0x12}, Size: 4},
		}},
	}
	floor := Floor{
		DatabaseID: [32]byte{1}, Revision: 1, Generation: 1, Provenance: ProvenanceFirst,
		AnchorCID: []byte{2}, Binding: Binding{AccountDID: testDID, Repository: "at://" + testDID},
		Head: []byte{3}, SnapshotKey: "0000000000000000", RecordCID: []byte{4},
		Segments: summaries,
	}
	encoded, err := encodeFloor(floor)
	require.NoError(t, err)
	decoded, err := decodeFloor(encoded)
	require.NoError(t, err)
	assert.Equal(t, summaries, decoded.Segments)
	assert.NoError(t, validateFloorPayload(decoded))
	require.NoError(t, validateSegmentSummaries(summaries))

	for _, invalid := range [][]SegmentSummary{
		{},
		{{TargetID: "a", Form: PayloadFormPacked}},
		{{TargetID: "a", Form: PayloadFormSettings}},
	} {
		require.Error(t, validateSegmentSummaries(invalid))
	}
}

func TestRecordCarriesPerTargetSegments(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)

	contents := map[string][]byte{"init.lua": []byte("vim.opt.number = true\n")}
	entryEntries, err := publication.SnapshotEntries(model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{v4EntriesTarget()},
		Entries: []model.Entry{{
			TargetID: "files",
			File: &model.FileEntry{
				Path: "init.lua", State: model.FilePresent, Kind: model.FileRegular,
				Content: contents["init.lua"], Mode: 0o600,
			},
		}},
	})
	require.NoError(t, err)
	packedSnapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{v4PackedTarget()},
		Entries: []model.Entry{{
			TargetID: "config",
			File: &model.FileEntry{
				Path: "settings.json", State: model.FilePresent, Kind: model.FileRegular,
				Content: []byte(`{"theme":"dark"}`), Mode: 0o644,
			},
		}},
	}
	packed, err := packed.Pack(packedSnapshot)
	require.NoError(t, err)
	packedCID, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	settings := []publication.SnapshotSetting{{
		SchemaID: "org.gnome.desktop.interface", Path: "/org/gnome/desktop/interface/", Key: "color-scheme",
		State: model.SettingPresent,
		Value: &model.VariantValue{Type: "s", Text: "prefer-dark"},
	}}
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion,
		Vault:         f.binding.Vault,
		PublicationID: [16]byte{1},
		Segments: []publication.SnapshotSegment{
			{
				Target: v4PackedTarget(),
				Form:   publication.SegmentFormPacked,
				Blob: publication.BlobReference{
					CID:      packedCID,
					Size:     uint64(len(packed.Payload)),
					MIMEType: publication.SnapshotBlobMIMEType,
				},
			},
			{Target: v4SettingsTarget(), Form: publication.SegmentFormSettings, Settings: settings},
			{Target: v4EntriesTarget(), Form: publication.SegmentFormEntries, Entries: entryEntries},
		},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: f.binding.Vault, SnapshotCID: recordCID,
	})
	require.NoError(t, err)

	summary := summariesOfRecord(record.Segments)
	require.Len(t, summary, 3)
	assert.Equal(t, "config", summary[0].TargetID)
	assert.Equal(t, PayloadFormPacked, summary[0].Form)
	assert.Equal(t, "desktop", summary[1].TargetID)
	assert.Equal(t, PayloadFormSettings, summary[1].Form)
	assert.Equal(t, "files", summary[2].TargetID)
	assert.Equal(t, PayloadFormFileSet, summary[2].Form)

	encodedFloor, err := encodeFloor(Floor{
		DatabaseID: [32]byte{1}, Revision: 1, Generation: 1, Provenance: ProvenanceFirst,
		AnchorCID: bytes.Clone(recordCID), Binding: f.binding,
		SuppliedContext: SuppliedContext{RepositoryRevision: "r", RepositoryDigest: []byte{1, 2}},
		Head:            head, SnapshotKey: key, RecordCID: recordCID, Segments: summary,
	})
	require.NoError(t, err)
	decodedFloor, err := decodeFloor(encodedFloor)
	require.NoError(t, err)
	assert.Equal(t, summary, decodedFloor.Segments)
	assert.Equal(t, summariesOfRecord(record.Segments), decodedFloor.Segments)

	_ = contents
}

func TestCandidateSettingsOnlyCarriesNoPayload(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, _ := newStore(t, f)
	defer func() { assert.NoError(t, store.Close()) }()
	ctx := context.Background()

	settings := []publication.SnapshotSetting{{
		SchemaID: "org.gnome.desktop.interface", Path: "/org/gnome/desktop/interface/", Key: "color-scheme",
		State: model.SettingReset,
	}}
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion,
		Vault:         f.binding.Vault,
		PublicationID: [16]byte{2},
		Segments: []publication.SnapshotSegment{
			{Target: v4SettingsTarget(), Form: publication.SegmentFormSettings, Settings: settings},
		},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: f.binding.Vault, SnapshotCID: recordCID,
	})
	require.NoError(t, err)
	observation := Observation{
		Origin: f.binding, SuppliedContext: SuppliedContext{RepositoryRevision: "r", RepositoryDigest: []byte{1}},
		Head: head, Snapshots: []SnapshotBlock{{Key: key, Raw: raw}},
	}
	candidate := CandidateInput{
		SnapshotKey: key, SnapshotRecord: raw, HeadRecord: head,
		Segments: []CandidateSegment{{
			TargetID: "desktop", Form: PayloadFormSettings, SettingsDigest: publication.SettingsDigest(settings),
		}},
		Payloads: [][]byte{nil},
	}
	review := attemptReview()
	emptyView := attemptView(f, observation, true)
	proposal, err := store.PrepareAttempt(ctx, candidate, emptyView, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, emptyView, review, proposal.Confirmation)
	require.NoError(t, err)
	require.Len(t, attempt.Segments, 1)
	assert.Equal(t, PayloadFormSettings, attempt.Segments[0].Form)

	dispatch, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, emptyView, review)
	require.NoError(t, err)
	upload, err := store.BeginUpload(ctx, attempt.ID, dispatch.StateToken, emptyView, review, dispatch.Confirmation)
	require.NoError(t, err)
	assert.Empty(t, uploadPayload(upload))
	assert.Empty(t, upload.Entries)
}

func TestCandidateEntriesAndSettingsPrepareTogether(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, _ := newStore(t, f)
	defer func() { assert.NoError(t, store.Close()) }()
	ctx := context.Background()

	entries, err := publication.SnapshotEntries(model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{v4EntriesTarget()},
		Entries: []model.Entry{{
			TargetID: "files",
			File: &model.FileEntry{
				Path: "init.lua", State: model.FilePresent, Kind: model.FileRegular,
				Content: []byte("synthetic entries payload"), Mode: 0o600,
			},
		}},
	})
	require.NoError(t, err)
	settings := []publication.SnapshotSetting{{
		SchemaID: "org.gnome.desktop.interface", Path: "/org/gnome/desktop/interface/", Key: "color-scheme",
		State: model.SettingPresent, Value: &model.VariantValue{Type: "s", Text: "prefer-dark"},
	}}
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: f.binding.Vault, PublicationID: [16]byte{3},
		Segments: []publication.SnapshotSegment{
			{Target: v4SettingsTarget(), Form: publication.SegmentFormSettings, Settings: settings},
			{Target: v4EntriesTarget(), Form: publication.SegmentFormEntries, Entries: entries},
		},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: f.binding.Vault, SnapshotCID: recordCID,
	})
	require.NoError(t, err)
	observation := Observation{
		Origin: f.binding, SuppliedContext: SuppliedContext{RepositoryRevision: "r", RepositoryDigest: []byte{1}},
		Head: head, Snapshots: []SnapshotBlock{{Key: key, Raw: raw}},
	}
	candidate := CandidateInput{
		SnapshotKey: key, SnapshotRecord: raw, HeadRecord: head,
		Segments: []CandidateSegment{
			{
				TargetID: "desktop", Form: PayloadFormSettings,
				SettingsDigest: publication.SettingsDigest(settings),
			},
			{
				TargetID: "files", Form: PayloadFormFileSet,
				Entries: []PayloadEntryReference{{
					Path: "init.lua", CID: entries[0].Blob.CID, Size: entries[0].Size,
				}},
			},
		},
		Payloads: [][]byte{nil, nil},
		Entries: []publication.PayloadEntry{{
			Path: "init.lua", Mode: 0o600, Size: uint64(len("synthetic entries payload")),
			Content: []byte("synthetic entries payload"),
		}},
	}
	review := attemptReview()
	view := attemptView(f, observation, true)
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	require.Len(t, attempt.Segments, 2)
	assert.Equal(t, PayloadFormSettings, attempt.Segments[0].Form)
	assert.Equal(t, PayloadFormFileSet, attempt.Segments[1].Form)

	dispatch, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	upload, err := store.BeginUpload(ctx, attempt.ID, dispatch.StateToken, view, review, dispatch.Confirmation)
	require.NoError(t, err)
	assert.Len(t, upload.Payloads, 2)
	assert.Empty(t, upload.Payloads[0])
	require.Len(t, upload.Entries, 1)
	assert.Equal(t, []byte("synthetic entries payload"), upload.Entries[0].Payload)

	submission, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = store.BeginFileSetSubmission(
		ctx, attempt.ID, submission.StateToken, view, review, submission.Confirmation,
		[]PayloadEntryReference{{
			Path: "init.lua", CID: entries[0].Blob.CID, Size: entries[0].Size,
		}},
	)
	require.NoError(t, err)
}

func TestCandidateSegmentsMustMatchTheRecordSummaries(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, _ := newStore(t, f)
	defer func() { assert.NoError(t, store.Close()) }()
	ctx := context.Background()

	settings := []publication.SnapshotSetting{{
		SchemaID: "org.gnome.desktop.interface", Path: "/org/gnome/desktop/interface/", Key: "color-scheme",
		State: model.SettingReset,
	}}
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: f.binding.Vault, PublicationID: [16]byte{4},
		Segments: []publication.SnapshotSegment{
			{Target: v4SettingsTarget(), Form: publication.SegmentFormSettings, Settings: settings},
		},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(raw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: f.binding.Vault, SnapshotCID: recordCID,
	})
	require.NoError(t, err)
	observation := Observation{
		Origin: f.binding, SuppliedContext: SuppliedContext{RepositoryRevision: "r", RepositoryDigest: []byte{1}},
		Head: head, Snapshots: []SnapshotBlock{{Key: key, Raw: raw}},
	}
	view := attemptView(f, observation, true)
	review := attemptReview()
	for name, segment := range map[string]CandidateSegment{
		"settings digest": {
			TargetID: "desktop", Form: PayloadFormSettings, SettingsDigest: [32]byte{0x7f},
		},
		"form": {
			TargetID: "desktop", Form: PayloadFormPacked,
			Blob: &publication.BlobReference{CID: []byte{0x01, 0x55, 0x12}, Size: 8},
		},
		"target": {
			TargetID: "other", Form: PayloadFormSettings,
			SettingsDigest: publication.SettingsDigest(settings),
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := CandidateInput{
				SnapshotKey: key, SnapshotRecord: raw, HeadRecord: head,
				Segments: []CandidateSegment{segment},
				Payloads: [][]byte{nil},
			}
			_, err := store.PrepareAttempt(ctx, candidate, view, review)
			requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)
		})
	}
}

const largeFileSetEntryCount = int(publication.MaxSnapshotEntries)

func largeFileSetPaths() []string {
	paths := make([]string, 0, largeFileSetEntryCount)
	for index := range largeFileSetEntryCount {
		paths = append(paths, fmt.Sprintf("d%02d.conf", index))
	}
	return paths
}

func oversizedFloorFileSetPaths() []string {
	paths := make([]string, 0, largeFileSetEntryCount)
	for index := range largeFileSetEntryCount {
		paths = append(paths, fmt.Sprintf("%03d-%s.lua", index, strings.Repeat("x", 1010)))
	}
	return paths
}

func newLargeFileSetFixture(t *testing.T) fileSetAttemptFixture {
	t.Helper()
	return newFileSetAttemptFixture(t, largeFileSetPaths())
}

func largeFileSetRecord(t *testing.T, f fileSetAttemptFixture) validatedRecord {
	t.Helper()
	record, err := publication.DecodeSnapshot(f.raw)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(f.raw)
	require.NoError(t, err)
	return validatedRecord{
		ref: RecordReference{Key: f.key, CID: recordCID, Sequence: record.PublicationSeq},
		raw: bytes.Clone(f.raw),
	}
}

func insertStoredRecord(t *testing.T, store *Store, table string, record validatedRecord) {
	t.Helper()
	_, err := store.db.ExecContext(
		context.Background(),
		"INSERT INTO "+table+"(cid,record_key,sequence,raw,logical_bytes) VALUES(?,?,?,?,?)",
		record.ref.CID,
		record.ref.Key,
		int64(record.ref.Sequence),
		record.raw,
		int64(recordLogicalBytes(record)),
	)
	require.NoError(t, err)
}

func seedFileSetAcceptedPosition(t *testing.T, store *Store, f fileSetAttemptFixture) (Floor, []byte) {
	t.Helper()
	ctx := context.Background()
	record, err := publication.DecodeSnapshot(f.raw)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(f.raw)
	require.NoError(t, err)
	suppliedContext := SuppliedContext{RepositoryRevision: "revision-1", RepositoryDigest: []byte{1, 2, 3}}
	setDigest := makeSetDigest([]SnapshotBlock{{Key: f.key, Raw: f.raw}})
	observationDigest, err := makeObservationDigest(store.binding, suppliedContext, f.head, setDigest)
	require.NoError(t, err)
	reference := RecordReference{Key: f.key, CID: recordCID, Sequence: record.PublicationSeq}
	floor := Floor{
		DatabaseID:        store.databaseID,
		Revision:          1,
		Generation:        1,
		Provenance:        ProvenanceFirst,
		AnchorCID:         bytes.Clone(recordCID),
		Binding:           store.binding,
		SuppliedContext:   suppliedContext,
		Head:              bytes.Clone(f.head),
		SnapshotKey:       f.key,
		Sequence:          record.PublicationSeq,
		PublicationID:     record.PublicationID,
		RecordCID:         bytes.Clone(recordCID),
		ObservationDigest: observationDigest,
		Segments:          summariesOfRecord(record.Segments),
	}
	body, err := makeEventBody(
		ModeFirstUse,
		"",
		nil,
		floor,
		[]RecordReference{reference},
		"first_use",
		observationDigest,
		setDigest,
	)
	require.NoError(t, err)
	eventDigest := domainHash("systems.lamb.dottie.local-publication-event.v1", body)
	floor.AcceptedEventDigest = eventDigest
	encodedFloor, err := encodeFloor(floor)
	require.NoError(t, err)
	stored := validatedRecord{ref: reference, raw: bytes.Clone(f.raw)}
	_, err = store.db.ExecContext(
		ctx,
		"INSERT INTO accepted_records(cid,record_key,sequence,raw,logical_bytes) VALUES(?,?,?,?,?)",
		reference.CID,
		reference.Key,
		int64(reference.Sequence),
		stored.raw,
		int64(recordLogicalBytes(stored)),
	)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"INSERT INTO accepted_events(revision,mode,reason,stop,old_floor,new_floor,body,digest,logical_bytes) VALUES(1,?,?,?,NULL,?,?,?,?)",
		string(ModeFirstUse),
		"",
		"first_use",
		encodedFloor,
		body,
		eventDigest[:],
		int64(eventLogicalBytes(body, eventDigest[:], nil, encodedFloor, string(ModeFirstUse), "", "first_use")),
	)
	require.NoError(t, err)
	_, err = store.db.ExecContext(ctx, "INSERT INTO active_floor(singleton,floor) VALUES(1,?)", encodedFloor)
	require.NoError(t, err)
	for _, key := range []string{"revision", "generation"} {
		_, err = store.db.ExecContext(ctx, "UPDATE store_meta SET value=? WHERE key=?", uint64Bytes(1), key)
		require.NoError(t, err)
	}
	expected, err := decodeFloor(encodedFloor)
	require.NoError(t, err)
	return expected, encodedFloor
}

func TestFileSetAcceptedPositionLoadsAfterStoreReopen(t *testing.T) {
	ctx := context.Background()
	f := newLargeFileSetFixture(t)
	require.Greater(t, len(f.raw), publication.MaxRecordBytes)
	record, err := publication.DecodeSnapshot(f.raw)
	require.NoError(t, err)
	require.Len(t, recordEntriesOf(record), largeFileSetEntryCount)

	store, directory := newStore(t, fixture{t: t, binding: f.binding})
	expected, encodedFloor := seedFileSetAcceptedPosition(t, store, f)
	require.LessOrEqual(t, len(encodedFloor), 65536)

	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, expected, loaded)
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, reopened.Close()) })
	loaded, present, err = reopened.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, expected, loaded)
	state, err := reopened.readState(ctx, reopened.db, StageLoad)
	require.NoError(t, err)
	require.NotNil(t, state.floor)
	assert.Equal(t, expected, *state.floor)
}

func TestFileSetAcceptedPositionRefusesOversizedFloor(t *testing.T) {
	ctx := context.Background()
	f := newFileSetAttemptFixture(t, oversizedFloorFileSetPaths())
	require.Greater(t, len(f.raw), publication.MaxRecordBytes)

	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	_, encodedFloor := seedFileSetAcceptedPosition(t, store, f)
	require.Greater(t, len(encodedFloor), 65536)

	_, _, err := store.Load(ctx)
	requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
}

func TestLargeFileSetRecordReadsThroughQueryAndVerify(t *testing.T) {
	ctx := context.Background()
	f := newLargeFileSetFixture(t)
	record := largeFileSetRecord(t, f)
	require.Greater(t, len(record.raw), publication.MaxRecordBytes)

	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	insertStoredRecord(t, store, "accepted_records", record)
	insertStoredRecord(t, store, "cache_records", record)

	for _, table := range []string{"accepted_records", "cache_records"} {
		stored, err := store.queryRecord(ctx, store.db, table, record.ref.CID, StageLoad)
		require.NoError(t, err, table)
		verified, err := store.verifyStoredRecord(stored, StageLoad)
		require.NoError(t, err, table)
		assert.Equal(t, record.ref, verified.ref, table)
		assert.Equal(t, record.raw, verified.raw, table)
	}
}

func TestStoredRecordAboveFileSetCeilingIsRefusedBeforeFetch(t *testing.T) {
	ctx := context.Background()
	f := newLargeFileSetFixture(t)
	record := largeFileSetRecord(t, f)

	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	oversized := record
	oversized.raw = make([]byte, publication.MaxFileSetRecordBytes+1)
	insertStoredRecord(t, store, "accepted_records", oversized)

	_, err := store.queryRecord(ctx, store.db, "accepted_records", record.ref.CID, StageLoad)
	requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
}

func oversizedPackedShapedRecord(t *testing.T) []byte {
	t.Helper()
	cast, err := publication.RawPayloadCID([]byte("synthetic packed payload"))
	require.NoError(t, err)
	blobCID, err := cid.Cast(cast)
	require.NoError(t, err)
	encoded, err := atdata.MarshalCBOR(map[string]any{
		"$type":          publication.SnapshotNSID,
		"schemaVersion":  publication.SchemaVersion,
		"vault":          make([]byte, 32),
		"publicationId":  make([]byte, 16),
		"publicationSeq": int64(0),
		"parent":         []byte{},
		"blob": atdata.Blob{
			Ref:      atdata.CIDLink(blobCID),
			MimeType: strings.Repeat("a", publication.MaxRecordBytes),
			Size:     1,
		},
	})
	require.NoError(t, err)
	return encoded
}

func TestPackedShapedRecordAbovePackedLimitIsRefused(t *testing.T) {
	ctx := context.Background()
	raw := oversizedPackedShapedRecord(t)
	require.Greater(t, len(raw), publication.MaxRecordBytes)
	require.LessOrEqual(t, len(raw), publication.MaxFileSetRecordBytes)

	_, err := publication.DecodeSnapshot(raw)
	require.Error(t, err)
	var violation *publication.ViolationError
	require.ErrorAs(t, err, &violation)
	assert.Equal(t, "record", violation.Field())
	assert.Equal(t, "size_limit", violation.Reason())

	f := newLargeFileSetFixture(t)
	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	packedCID, err := publication.RawPayloadCID(raw)
	require.NoError(t, err)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	packed := validatedRecord{ref: RecordReference{Key: key, CID: packedCID}, raw: raw}
	insertStoredRecord(t, store, "accepted_records", packed)
	insertStoredRecord(t, store, "cache_records", packed)

	for _, table := range []string{"accepted_records", "cache_records"} {
		stored, err := store.queryRecord(ctx, store.db, table, packed.ref.CID, StageLoad)
		require.NoError(t, err, table)
		_, err = store.verifyStoredRecord(stored, StageLoad)
		requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
	}

	_, err = validateSuppliedRepositoryView(
		SuppliedRepositoryView{
			Origin:          f.binding,
			Scope:           ViewScopeWholeRepository,
			SuppliedContext: SuppliedContext{RepositoryRevision: "revision-1", RepositoryDigest: []byte{1, 2, 3}},
			Head:            f.head,
			Snapshots:       []SnapshotBlock{{Key: key, Raw: raw}},
		},
		f.binding,
		DefaultLimits(),
		false,
	)
	requireErrorMetadata(t, err, ErrInvalid, StageInput, ReasonRecordSet)
}

func TestVerifyAcceptedRecordsAuditsLargeFileSetReference(t *testing.T) {
	ctx := context.Background()
	f := newLargeFileSetFixture(t)
	record := largeFileSetRecord(t, f)
	require.Greater(t, len(record.raw), publication.MaxRecordBytes)

	store, _ := newStore(t, fixture{t: t, binding: f.binding})
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	insertStoredRecord(t, store, "accepted_records", record)

	require.NoError(
		t,
		store.verifyAcceptedRecords(
			ctx,
			store.db,
			map[string]bool{string(record.ref.CID): true},
			StageLoad,
		),
	)
	requireErrorMetadata(
		t,
		store.verifyAcceptedRecords(ctx, store.db, map[string]bool{}, StageLoad),
		ErrSchema,
		StageLoad,
		ReasonCorrupt,
	)
}

func TestSuppliedViewAcceptsLargeFileSetBlock(t *testing.T) {
	f := newLargeFileSetFixture(t)
	require.Greater(t, len(f.raw), publication.MaxRecordBytes)
	view, err := validateSuppliedRepositoryView(
		SuppliedRepositoryView{
			Origin:          f.binding,
			Scope:           ViewScopeWholeRepository,
			SuppliedContext: SuppliedContext{RepositoryRevision: "revision-1", RepositoryDigest: []byte{1, 2, 3}},
			Head:            f.head,
			Snapshots:       []SnapshotBlock{{Key: f.key, Raw: f.raw}},
		},
		f.binding,
		DefaultLimits(),
		false,
	)
	require.NoError(t, err)
	require.Len(t, view.blocks, 1)
	assert.Equal(t, f.raw, view.blocks[0].raw)
	assert.Equal(t, f.key, view.blocks[0].ref.Key)
}

func TestLargeFileSetRecordReusesAcrossCapacityAndInsert(t *testing.T) {
	ctx := context.Background()
	f := newLargeFileSetFixture(t)
	record := largeFileSetRecord(t, f)
	require.Greater(t, len(record.raw), publication.MaxRecordBytes)
	logical := recordLogicalBytes(record)

	limits := DefaultLimits()
	limits.AcceptedRecordCount = 1
	limits.AcceptedEventCount = 1
	limits.AcceptedLogicalBytes = logical

	exact, _ := newStore(t, fixture{t: t, binding: f.binding}, limits)
	t.Cleanup(func() { assert.NoError(t, exact.Close()) })
	exactTx, err := exact.db.TestConn().BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = exactTx.Rollback() })
	require.NoError(
		t,
		exact.checkAcceptedCapacityWithReservation(ctx, exactTx, []validatedRecord{record}, 0, nil, StageAccept),
	)
	require.NoError(t, insertAcceptedRecord(ctx, exactTx, record))
	require.NoError(t, insertAcceptedRecord(ctx, exactTx, record))
	require.NoError(
		t,
		exact.checkAcceptedCapacityWithReservation(ctx, exactTx, []validatedRecord{record}, 0, nil, StageAccept),
	)
	require.NoError(t, exactTx.Commit())
	var count, storedBytes int64
	require.NoError(
		t,
		exact.db.QueryRowContext(
			ctx,
			"SELECT COUNT(*),COALESCE(SUM(logical_bytes),0) FROM accepted_records",
		).Scan(&count, &storedBytes),
	)
	assert.Equal(t, int64(1), count)
	assert.Equal(t, int64(logical), storedBytes)

	limits.AcceptedLogicalBytes = logical - 1
	over, _ := newStore(t, fixture{t: t, binding: f.binding}, limits)
	t.Cleanup(func() { assert.NoError(t, over.Close()) })
	overTx, err := over.db.TestConn().BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = overTx.Rollback() })
	requireErrorMetadata(
		t,
		over.checkAcceptedCapacityWithReservation(ctx, overTx, []validatedRecord{record}, 0, nil, StageAccept),
		ErrLimit,
		StageAccept,
		ReasonCapacity,
	)
	require.NoError(t, insertAcceptedRecord(ctx, overTx, record))
	requireErrorMetadata(
		t,
		over.checkAcceptedCapacityWithReservation(ctx, overTx, []validatedRecord{record}, 0, nil, StageAccept),
		ErrLimit,
		StageAccept,
		ReasonCapacity,
	)
}

func TestPublicationReadAcceptedMaterialFinalizedOwnerSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendSpaces)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	current := attemptView(f, f.observation(1), false)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	finalized, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	require.NoError(t, err)
	require.Equal(t, AttemptRetiredSuccess, finalized.Attempt.Lifecycle)
	expectedFloor := cloneFloor(finalized.Floor)
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	before := acceptedMaterialObservedState(t, reopened, attempt.ID)
	beforeRows := readAttemptLogicalRows(t, reopened)
	material, err := reopened.ReadAcceptedMaterial(ctx, f.binding, expectedFloor)
	require.NoError(t, err)
	require.Equal(t, expectedFloor, material.Floor)
	require.Equal(t, candidate.SnapshotRecord, material.SnapshotRecord)
	require.Equal(t, acceptedPayload(candidate), acceptedPayload(material))
	assert.Equal(t, expectedFloor.DatabaseID, material.Floor.DatabaseID)
	assert.Equal(t, expectedFloor.Generation, material.Floor.Generation)
	require.NotNil(t, material.Floor.SuppliedContext.Policy)

	material.Floor.AnchorCID[0] ^= 0xff
	material.Floor.Head[0] ^= 0xff
	material.Floor.RecordCID[0] ^= 0xff
	testBlobCID(material.Floor)[0] ^= 0xff
	material.Floor.SuppliedContext.RepositoryDigest[0] ^= 0xff
	material.Floor.SuppliedContext.Policy.Identity[0] ^= 0xff
	material.SnapshotRecord[0] ^= 0xff
	acceptedPayload(material)[0] ^= 0xff

	again, err := reopened.ReadAcceptedMaterial(ctx, f.binding, expectedFloor)
	require.NoError(t, err)
	assert.Equal(t, expectedFloor, again.Floor)
	assert.Equal(t, candidate.SnapshotRecord, again.SnapshotRecord)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(again))
	after := acceptedMaterialObservedState(t, reopened, attempt.ID)
	assert.Equal(t, before, after)
	assert.Equal(t, beforeRows, readAttemptLogicalRows(t, reopened))
}

func TestPublicationReadAcceptedMaterialPositionOnlyAcceptanceIsNotRetained(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	observation := f.observation(1)
	proposal, err := store.Prepare(ctx, ModeFirstUse, observation, f.payload)
	require.NoError(t, err)
	floor, err := store.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	_, _, err = store.Load(ctx)
	require.NoError(t, err)
	beforeRows := readAttemptLogicalRows(t, store)
	beforeFloor, beforeHistory := acceptedMaterialPositionState(t, store)

	material, err := store.ReadAcceptedMaterial(ctx, f.binding, floor)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialNotRetained)
	assert.Equal(t, AcceptedMaterial{}, material)
	assert.Equal(t, beforeRows, readAttemptLogicalRows(t, store))
	afterFloor, afterHistory := acceptedMaterialPositionState(t, store)
	assert.Equal(t, beforeFloor, afterFloor)
	assert.Equal(t, beforeHistory, afterHistory)
	var retained int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications").Scan(&retained))
	assert.Zero(t, retained)
	assert.NoError(t, assertPayloadDirectoryAbsent(directory))
}

func TestPublicationReadAcceptedMaterialRequiresExistingFloorAndValidContext(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	store, directory := newStore(t, f)
	defer store.Close()

	material, err := store.ReadAcceptedMaterial(ctx, f.binding, Floor{})
	requireErrorMetadata(t, err, ErrContinuity, StageReadAcceptedMaterial, ReasonFirstUseRequired)
	assert.Equal(t, AcceptedMaterial{}, material)
	require.NoError(t, assertPayloadDirectoryAbsent(directory))

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	material, err = store.ReadAcceptedMaterial(canceled, f.binding, Floor{})
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonCanceled)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, AcceptedMaterial{}, material)

	//nolint:staticcheck // the nil context is the input under test: it must refuse with ReasonContext
	material, err = store.ReadAcceptedMaterial(nil, f.binding, Floor{})
	requireErrorMetadata(t, err, ErrInvalid, StageReadAcceptedMaterial, ReasonContext)
	assert.Equal(t, AcceptedMaterial{}, material)

	require.NoError(t, store.Close())
	material, err = store.ReadAcceptedMaterial(ctx, f.binding, Floor{})
	requireErrorMetadata(t, err, ErrClosed, StageReadAcceptedMaterial, ReasonClosed)
	assert.Equal(t, AcceptedMaterial{}, material)
}

func TestPublicationReadAcceptedMaterialRequiresIndependentBindingAndCompleteFloor(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendSpaces)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	current := attemptView(f, f.observation(1), false)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	finalized, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	require.NoError(t, err)
	defer store.Close()

	wrongBinding := f.binding
	wrongBinding.Vault[0] ^= 0xff
	require.NoError(t, validateBinding(wrongBinding))
	require.NotEqual(t, f.binding, wrongBinding)
	material, err := store.ReadAcceptedMaterial(ctx, wrongBinding, finalized.Floor)
	assert.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrInvalid, StageReadAcceptedMaterial, ReasonBinding)

	require.NotEmpty(t, finalized.Floor.AnchorCID)
	require.NotEmpty(t, finalized.Floor.Head)
	require.NotEmpty(t, finalized.Floor.RecordCID)
	require.NotEmpty(t, testBlobCID(finalized.Floor))
	require.NotEmpty(t, finalized.Floor.SuppliedContext.RepositoryDigest)
	require.NotNil(t, finalized.Floor.SuppliedContext.Policy)
	require.NotEmpty(t, finalized.Floor.SuppliedContext.Policy.Identity)

	mutations := []struct {
		name   string
		mutate func(*Floor)
	}{
		{"database-id", func(floor *Floor) { floor.DatabaseID[0] ^= 0xff }},
		{"generation", func(floor *Floor) { floor.Generation++ }},
		{"revision", func(floor *Floor) { floor.Revision++ }},
		{"provenance", func(floor *Floor) { floor.Provenance = ProvenanceReplace }},
		{"anchor", func(floor *Floor) { floor.AnchorCID[0] ^= 0xff }},
		{"head", func(floor *Floor) { floor.Head[0] ^= 0xff }},
		{"publication-id", func(floor *Floor) { floor.PublicationID[0] ^= 0xff }},
		{"record-cid", func(floor *Floor) { floor.RecordCID[0] ^= 0xff }},
		{"blob-cid", func(floor *Floor) { floor.Segments[0].BlobCID[0] ^= 0xff }},
		{"blob-size", func(floor *Floor) { floor.Segments[0].BlobSize++ }},
		{"observation-digest", func(floor *Floor) { floor.ObservationDigest[0] ^= 0xff }},
		{"accepted-event-digest", func(floor *Floor) { floor.AcceptedEventDigest[0] ^= 0xff }},
		{"repository-context", func(floor *Floor) { floor.SuppliedContext.RepositoryDigest[0] ^= 0xff }},
		{"policy-context", func(floor *Floor) { floor.SuppliedContext.Policy.Identity[0] ^= 0xff }},
		{"repository-revision", func(floor *Floor) { floor.SuppliedContext.RepositoryRevision += "x" }},
		{"policy-revision", func(floor *Floor) { floor.SuppliedContext.Policy.Revision += "x" }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			expected := cloneFloor(finalized.Floor)
			test.mutate(&expected)
			material, err := store.ReadAcceptedMaterial(ctx, f.binding, expected)
			assert.Equal(t, AcceptedMaterial{}, material)
			requireErrorMetadata(t, err, ErrContinuity, StageReadAcceptedMaterial, ReasonStale)
		})
	}

	material, err = store.ReadAcceptedMaterial(ctx, f.binding, Floor{})
	requireErrorMetadata(t, err, ErrInvalid, StageReadAcceptedMaterial, ReasonBinding)
	assert.Equal(t, AcceptedMaterial{}, material)
	malformedFloor := cloneFloor(finalized.Floor)
	malformedFloor.SnapshotKey = ""
	material, err = store.ReadAcceptedMaterial(ctx, f.binding, malformedFloor)
	requireErrorMetadata(t, err, ErrInvalid, StageReadAcceptedMaterial, ReasonRecordSet)
	assert.Equal(t, AcceptedMaterial{}, material)
	assert.NoError(t, assertPayloadDirectoryPresent(directory))
}

func TestPublicationReadAcceptedMaterialFencedUntilExplicitReadback(t *testing.T) {
	for _, mode := range []string{"commit-then-error", "rollback-then-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendSpaces)
			f.appendRecord(t, 0)
			store, _ := newStore(t, f)
			defer store.Close()
			candidate := attemptCandidate(f, 0)
			empty := attemptView(f, f.observation(1), true)
			review := attemptReview()
			attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
			current := attemptView(f, f.observation(1), false)
			loaded, err := store.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
			require.NoError(t, err)
			if mode == "rollback-then-error" {
				installDeferredAttemptCommitFailure(
					t,
					store,
					"CREATE TEMP TRIGGER fail_material_finalize_commit AFTER INSERT ON main.retained_publications BEGIN INSERT INTO attempt_commit_child(id) VALUES(1); END",
				)
			}
			var prospective Floor
			var captureErr error
			store.commitTransaction = func(tx *sql.Tx) error {
				prospective, captureErr = acceptedMaterialFloorInTransaction(tx)
				if captureErr != nil {
					return captureErr
				}
				if err := tx.Commit(); err != nil {
					return err
				}
				if mode == "commit-then-error" {
					return errors.New("commit canary")
				}
				return nil
			}
			if mode == "rollback-then-error" {
				store.commitTransaction = func(tx *sql.Tx) error {
					prospective, captureErr = acceptedMaterialFloorInTransaction(tx)
					if captureErr != nil {
						return captureErr
					}
					return tx.Commit()
				}
			}

			finalized, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
			requireErrorMetadata(t, err, ErrStorage, StageFinalize, ReasonCommitUnknown)
			assert.Equal(t, Finalization{}, finalized)
			require.NoError(t, captureErr)
			assert.NotEqual(t, Floor{}, prospective)
			assert.True(t, store.needsReadback)

			material, err := store.ReadAcceptedMaterial(ctx, f.binding, prospective)
			requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonCommitUnknown)
			assert.Equal(t, AcceptedMaterial{}, material)
			assert.True(t, store.needsReadback)

			floor, present, err := store.Load(ctx)
			require.NoError(t, err)
			assert.False(t, store.needsReadback)
			if mode == "commit-then-error" {
				assert.True(t, present)
				assert.Equal(t, prospective, floor)
				material, err = store.ReadAcceptedMaterial(ctx, f.binding, prospective)
				require.NoError(t, err)
				assert.Equal(t, candidate.SnapshotRecord, material.SnapshotRecord)
				assert.Equal(t, acceptedPayload(candidate), acceptedPayload(material))
			} else {
				assert.False(t, present)
				assert.Equal(t, Floor{}, floor)
				material, err = store.ReadAcceptedMaterial(ctx, f.binding, Floor{})
				requireErrorMetadata(t, err, ErrContinuity, StageReadAcceptedMaterial, ReasonFirstUseRequired)
				assert.Equal(t, AcceptedMaterial{}, material)
			}
		})
	}
}

type acceptedMaterialState struct {
	Floor          Floor
	HasFloor       bool
	History        HistoryPage
	Attempt        Attempt
	AttemptHistory AttemptPage
	Candidate      CandidateMaterial
}

func acceptedMaterialObservedState(t *testing.T, store *Store, attemptID [16]byte) acceptedMaterialState {
	t.Helper()
	ctx := context.Background()
	floor, hasFloor, err := store.Load(ctx)
	require.NoError(t, err)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	attempt, err := store.LoadAttempt(ctx, attemptID)
	require.NoError(t, err)
	attemptHistory, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	candidate, err := store.ReadCandidate(ctx, attemptID)
	require.NoError(t, err)
	return acceptedMaterialState{
		Floor:          floor,
		HasFloor:       hasFloor,
		History:        history,
		Attempt:        attempt,
		AttemptHistory: attemptHistory,
		Candidate:      candidate,
	}
}

func acceptedMaterialPositionState(t *testing.T, store *Store) (Floor, HistoryPage) {
	t.Helper()
	floor, present, err := store.Load(context.Background())
	require.NoError(t, err)
	require.True(t, present)
	history, err := store.History(context.Background(), 0, 10)
	require.NoError(t, err)
	return floor, history
}

func acceptedMaterialFloorInTransaction(tx *sql.Tx) (Floor, error) {
	var encoded []byte
	if err := tx.QueryRowContext(context.Background(), "SELECT floor FROM active_floor WHERE singleton=1").
		Scan(&encoded); err != nil {
		return Floor{}, err
	}
	return decodeFloor(encoded)
}

func assertPayloadDirectoryAbsent(directory string) error {
	_, err := os.Stat(filepath.Join(directory, payloadDirectoryName))
	if err == nil {
		return errors.New("payload directory exists")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func assertPayloadDirectoryPresent(directory string) error {
	info, err := os.Stat(filepath.Join(directory, payloadDirectoryName))
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("payload path is not a directory")
	}
	return nil
}

func TestPublicationAcceptedMaterialKeepsTheDeclaredBlobMediaType(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendSpaces)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	candidate := attemptCandidate(f, 0)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, attemptView(f, f.observation(1), true), candidate, review)
	current := attemptView(f, f.observation(1), false)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	finalized, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	require.NoError(t, err)

	material, err := store.ReadAcceptedMaterial(ctx, f.binding, finalized.Floor)
	require.NoError(t, err)
	record, err := publication.DecodeSnapshot(material.SnapshotRecord)
	require.NoError(t, err)
	assert.Equal(t, publication.SnapshotBlobMIMEType, testBlob(record).MIMEType)
}

func TestPublicationAttemptValidOrphanReuseAtExactCustodyLimit(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	candidate := attemptCandidate(f, 0)
	attemptLimits := DefaultAttemptLimits()
	attemptLimits.CustodyBytes = uint64(len(acceptedPayload(candidate)))
	attemptLimits.ManagedObjects = 1
	options := DefaultOpenOptions()
	options.AttemptLimits = attemptLimits
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	payloadDirectory := filepath.Join(directory, payloadDirectoryName)
	require.NoError(t, os.Mkdir(payloadDirectory, 0o700))
	payloadPath := filepath.Join(payloadDirectory, payloadBasename(acceptedPayload(candidate)))
	require.NoError(t, os.WriteFile(payloadPath, acceptedPayload(candidate), 0o600))
	store, err := OpenWithOptions(directory, f.binding, options)
	require.NoError(t, err)
	defer store.Close()
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, proposal.AttemptID, attempt.ID)
	stored, err := os.ReadFile(payloadPath)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), stored)
	var objects int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&objects))
	assert.Equal(t, 1, objects)
}

func TestPublicationAttemptOrphanReuseEnforcesCompletedUnionBytes(t *testing.T) {
	ctx := context.Background()
	for _, caseValue := range []struct {
		name   string
		refuse bool
	}{
		{"exact", false},
		{"one-byte-over", true},
	} {
		t.Run(caseValue.name, func(t *testing.T) {
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			candidate := attemptCandidate(f, 0)
			other := packFixtureContent(t, acceptedPayload(candidate), []byte("second orphan bytes"))
			otherCID, err := publication.RawPayloadCID(other)
			require.NoError(t, err)
			otherName := payloadBasename(other)
			otherSize := uint64(len(other))
			custodyLimit := uint64(len(acceptedPayload(candidate)))
			if caseValue.refuse {
				custodyLimit += otherSize - 1
			} else {
				custodyLimit += otherSize
			}
			attemptLimits := DefaultAttemptLimits()
			attemptLimits.CustodyBytes = custodyLimit
			attemptLimits.ManagedObjects = 2
			options := DefaultOpenOptions()
			options.AttemptLimits = attemptLimits
			directory := t.TempDir()
			require.NoError(t, os.Chmod(directory, 0o700))
			store, err := OpenWithOptions(directory, f.binding, options)
			require.NoError(t, err)
			defer store.Close()
			view := attemptView(f, f.observation(1), true)
			review := attemptReview()
			proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
			require.NoError(t, err)
			payloadDirectory := filepath.Join(directory, payloadDirectoryName)
			require.NoError(t, os.Mkdir(payloadDirectory, 0o700))
			candidateName := payloadBasename(acceptedPayload(candidate))
			candidatePath := filepath.Join(payloadDirectory, candidateName)
			require.NoError(t, os.WriteFile(candidatePath, acceptedPayload(candidate), 0o600))
			otherPath := filepath.Join(payloadDirectory, otherName)
			require.NoError(t, os.WriteFile(otherPath, other, 0o600))
			_, err = store.db.ExecContext(
				ctx,
				"INSERT INTO payload_objects(blob_cid,size,basename,logical_bytes) VALUES(?,?,?,?)",
				otherCID,
				int64(otherSize),
				otherName,
				int64(otherSize),
			)
			require.NoError(t, err)
			beforeCandidate, err := os.ReadFile(candidatePath)
			require.NoError(t, err)
			beforeRows := readAttemptLogicalRows(t, store)
			beforeEntries, err := os.ReadDir(payloadDirectory)
			require.NoError(t, err)
			beforeNames := directoryEntryNames(beforeEntries)
			_, err = store.PrepareAttempt(ctx, candidate, view, review)
			if caseValue.refuse {
				requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
				_, err = store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
				requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
				assert.Equal(t, beforeRows, readAttemptLogicalRows(t, store))
				afterEntries, err := os.ReadDir(payloadDirectory)
				require.NoError(t, err)
				assert.Equal(t, beforeNames, directoryEntryNames(afterEntries))
			} else {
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
				assert.Equal(t, proposal.AttemptID, attempt.ID)
			}
			afterCandidate, err := os.ReadFile(candidatePath)
			require.NoError(t, err)
			assert.Equal(t, beforeCandidate, afterCandidate)
			otherAfter, err := os.ReadFile(otherPath)
			require.NoError(t, err)
			assert.Equal(t, other, otherAfter)
		})
	}
}

func TestPublicationAttemptCataloguedMissingObjectCountsTowardUnionLimit(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	candidate := attemptCandidate(f, 0)
	other := packFixtureContent(t, acceptedPayload(candidate), []byte("catalogued missing bytes"))
	otherCID, err := publication.RawPayloadCID(other)
	require.NoError(t, err)
	otherName := payloadBasename(other)
	otherSize := int64(len(other))
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	for _, objectLimit := range []uint32{1, 2} {
		t.Run(strconv.FormatUint(uint64(objectLimit), 10), func(t *testing.T) {
			attemptLimits := DefaultAttemptLimits()
			attemptLimits.ManagedObjects = objectLimit
			attemptLimits.CustodyBytes = uint64(len(acceptedPayload(candidate)) + len(other) + 1)
			options := DefaultOpenOptions()
			options.AttemptLimits = attemptLimits
			directory := t.TempDir()
			require.NoError(t, os.Chmod(directory, 0o700))
			store, err := OpenWithOptions(directory, f.binding, options)
			require.NoError(t, err)
			defer store.Close()
			proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
			require.NoError(t, err)
			payloadDirectory := filepath.Join(directory, payloadDirectoryName)
			require.NoError(t, os.Mkdir(payloadDirectory, 0o700))
			candidatePath := filepath.Join(payloadDirectory, payloadBasename(acceptedPayload(candidate)))
			otherPath := filepath.Join(payloadDirectory, otherName)
			require.NoError(t, os.WriteFile(candidatePath, acceptedPayload(candidate), 0o600))
			_, err = store.db.ExecContext(
				ctx,
				"INSERT INTO payload_objects(blob_cid,size,basename,logical_bytes) VALUES(?,?,?,?)",
				otherCID,
				otherSize,
				otherName,
				otherSize,
			)
			require.NoError(t, err)
			beforeRows := readAttemptLogicalRows(t, store)
			beforeFile, err := os.ReadFile(candidatePath)
			require.NoError(t, err)
			beforeNames := directoryEntryNames(mustReadDir(t, payloadDirectory))
			_, err = store.PrepareAttempt(ctx, candidate, view, review)
			if objectLimit == 1 {
				requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
				result, err := store.CreateAttempt(
					ctx,
					proposal.StateToken,
					candidate,
					view,
					review,
					proposal.Confirmation,
				)
				requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
				assert.Equal(t, Attempt{}, result)
				assert.Equal(t, beforeRows, readAttemptLogicalRows(t, store))
				assert.Equal(t, beforeNames, directoryEntryNames(mustReadDir(t, payloadDirectory)))
			} else {
				require.NoError(t, err)
				result, err := store.CreateAttempt(
					ctx,
					proposal.StateToken,
					candidate,
					view,
					review,
					proposal.Confirmation,
				)
				require.NoError(t, err)
				assert.Equal(t, proposal.AttemptID, result.ID)
			}
			afterFile, err := os.ReadFile(candidatePath)
			require.NoError(t, err)
			assert.Equal(t, beforeFile, afterFile)
			_, missingErr := os.Stat(otherPath)
			assert.ErrorIs(t, missingErr, os.ErrNotExist)
		})
	}
}

func directoryEntryNames(entries []os.DirEntry) []string {
	names := make([]string, len(entries))
	for index, entry := range entries {
		names[index] = entry.Name()
	}
	return names
}

func mustReadDir(t *testing.T, path string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(path)
	require.NoError(t, err)
	return entries
}

func TestAttemptCustodyInventoryFailureBlocksIntakeButNotInspection(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	attemptLimits := DefaultAttemptLimits()
	attemptLimits.ManagedObjects = 1
	options := DefaultOpenOptions()
	options.AttemptLimits = attemptLimits
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := OpenWithOptions(directory, f.binding, options)
	require.NoError(t, err)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	abandon, err := store.PrepareAbandon(ctx, attempt.ID, nil)
	require.NoError(t, err)
	_, err = store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, nil, abandon.Confirmation)
	require.NoError(t, err)
	unknown := filepath.Join(directory, payloadDirectoryName, "unexpected-object")
	require.NoError(t, os.WriteFile(unknown, []byte("sentinel"), 0o600))
	second := candidateWithPublicationID(t, candidate, [16]byte{0x55})
	_, err = store.PrepareAttempt(ctx, second, view, review)
	requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, loaded.Lifecycle)
	page, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.Len(t, page.Attempts, 1)
	data, err := os.ReadFile(unknown)
	require.NoError(t, err)
	assert.Equal(t, []byte("sentinel"), data)
	require.NoError(t, os.Remove(unknown))
	payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
	require.NoError(t, os.Remove(payloadPath))
	missingCatalogCandidate := candidateWithPublicationID(t, candidate, [16]byte{0x56})
	missingProposal, err := store.PrepareAttempt(ctx, missingCatalogCandidate, view, review)
	require.NoError(t, err)
	_, err = store.CreateAttempt(
		ctx,
		missingProposal.StateToken,
		missingCatalogCandidate,
		view,
		review,
		missingProposal.Confirmation,
	)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateMissing)
	_, statErr := os.Stat(payloadPath)
	require.ErrorIs(t, statErr, os.ErrNotExist)
	var active int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM active_publication_attempt").Scan(&active))
	assert.Equal(t, 0, active)
	differentPayload := packFixtureContent(t, acceptedPayload(candidate), []byte("different retained candidate bytes"))
	different := candidateWithPayload(t, candidate, f.binding, differentPayload)
	_, err = store.PrepareAttempt(ctx, different, view, review)
	requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
	_, statErr = os.Stat(payloadPath)
	require.ErrorIs(t, statErr, os.ErrNotExist)
	loaded, err = store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, loaded.Lifecycle)
}
