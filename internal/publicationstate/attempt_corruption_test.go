package publicationstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
)

func TestPublicationAttemptMetadataCorruptionRefusesReadback(t *testing.T) {
	for _, damage := range []string{"event-digest", "reference", "reservation"} {
		t.Run(damage, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, _ := newStore(t, f)
			defer store.Close()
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
			var statement string
			switch damage {
			case "event-digest":
				statement = "UPDATE attempt_events SET digest=zeroblob(32) WHERE attempt_id=x'" + hexID(
					attempt.ID,
				) + "' AND ordinal=1"
			case "reference":
				statement = "DELETE FROM attempt_payload_refs WHERE attempt_id=x'" + hexID(attempt.ID) + "'"
			case "reservation":
				statement = "UPDATE attempt_reservations SET accepted_records=-1 WHERE attempt_id=x'" + hexID(
					attempt.ID,
				) + "'"
			}
			_, err = store.db.ExecContext(ctx, statement)
			require.NoError(t, err)
			_, _, err = store.Load(ctx)
			requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
		})
	}
}

type attemptProjectionSnapshot struct {
	lifecycle          string
	outcome            string
	blocked            string
	stateDigest        []byte
	mutationRevision   int64
	terminalEvidence   []byte
	retirementEvidence []byte
}

func readAttemptProjectionSnapshot(t *testing.T, store *Store, id [16]byte) attemptProjectionSnapshot {
	t.Helper()
	var snapshot attemptProjectionSnapshot
	require.NoError(
		t,
		store.db.QueryRowContext(context.Background(), "SELECT lifecycle,outcome,blocked,state_digest,mutation_revision,terminal_evidence,retirement_evidence FROM publication_attempts WHERE attempt_id=?", id[:]).
			Scan(&snapshot.lifecycle, &snapshot.outcome, &snapshot.blocked, &snapshot.stateDigest, &snapshot.mutationRevision, &snapshot.terminalEvidence, &snapshot.retirementEvidence),
	)
	return snapshot
}

func restoreAttemptProjectionSnapshot(t *testing.T, store *Store, id [16]byte, snapshot attemptProjectionSnapshot) {
	t.Helper()
	result, err := store.db.ExecContext(
		context.Background(),
		"UPDATE publication_attempts SET lifecycle=?,outcome=?,blocked=?,state_digest=?,mutation_revision=?,terminal_evidence=?,retirement_evidence=? WHERE attempt_id=?",
		snapshot.lifecycle,
		snapshot.outcome,
		snapshot.blocked,
		snapshot.stateDigest,
		snapshot.mutationRevision,
		snapshot.terminalEvidence,
		snapshot.retirementEvidence,
		id[:],
	)
	require.NoError(t, err)
	affected, err := result.RowsAffected()
	require.NoError(t, err)
	assert.Equal(t, int64(1), affected)
}

func TestPublicationAttemptReadbackRejectsPreSubmissionProjectionWithSubmissionJournal(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, empty, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, empty, review, proposal.Confirmation)
	require.NoError(t, err)
	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, empty, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, uploadProposal.StateToken, empty, review, uploadProposal.Confirmation)
	require.NoError(t, err)
	oldProjection := readAttemptProjectionSnapshot(t, store, attempt.ID)
	assert.Equal(t, string(AttemptUploadStarted), oldProjection.lifecycle)
	assert.Equal(t, string(OutcomeNotSubmitted), oldProjection.outcome)
	submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, empty, review)
	require.NoError(t, err)
	firstBatch, err := store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		empty,
		review,
		submissionProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, attempt.SnapshotRecordCID, firstBatch.ExpectedSnapshotCID)
	var submissionEvents int
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_events WHERE attempt_id=? AND kind='may-have-submitted'", attempt.ID[:]).
			Scan(&submissionEvents),
	)
	assert.Equal(t, 1, submissionEvents)
	restoreAttemptProjectionSnapshot(t, store, attempt.ID, oldProjection)
	corruptRows := readAttemptLogicalRows(t, store)
	store.needsReadback = true
	_, _, err = store.Load(ctx)
	requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
	assert.True(t, store.needsReadback)
	assert.Equal(t, corruptRows, readAttemptLogicalRows(t, store))
	secondBatch, err := store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		empty,
		review,
		submissionProposal.Confirmation,
	)
	requireErrorMetadata(t, err, ErrStorage, StageDispatch, ReasonCommitUnknown)
	assert.Equal(t, SubmissionMaterial{}, secondBatch)
	assert.Equal(t, corruptRows, readAttemptLogicalRows(t, store))
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonCorrupt)
	assert.Nil(t, reopened)
}

func TestPublicationAttemptReadbackRejectsPreOutcomeProjectionWithOutcomeJournal(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	oldProjection := readAttemptProjectionSnapshot(t, store, attempt.ID)
	assert.Equal(t, string(AttemptMayHaveSubmitted), oldProjection.lifecycle)
	assert.Equal(t, string(OutcomeUnresolved), oldProjection.outcome)
	current := attemptView(f, f.observation(1), false)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	assert.Equal(t, OutcomeCurrent, resolution.Outcome)
	restoreAttemptProjectionSnapshot(t, store, attempt.ID, oldProjection)
	corruptRows := readAttemptLogicalRows(t, store)
	store.needsReadback = true
	_, _, err = store.Load(ctx)
	requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
	assert.True(t, store.needsReadback)
	assert.Equal(t, corruptRows, readAttemptLogicalRows(t, store))
	require.NoError(t, store.Close())
	_, err = Open(directory, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonCorrupt)
}

func TestPublicationAttemptJournalRejectsSubmissionBeforeUpload(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	var uploadBody, submissionBody []byte
	var uploadDigest, submissionDigest []byte
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT body,digest FROM attempt_events WHERE attempt_id=? AND ordinal=2", attempt.ID[:]).
			Scan(&uploadBody, &uploadDigest),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT body,digest FROM attempt_events WHERE attempt_id=? AND ordinal=3", attempt.ID[:]).
			Scan(&submissionBody, &submissionDigest),
	)
	var uploadEvent, submissionEvent attemptEventWire
	require.NoError(t, strictJSON(uploadBody, &uploadEvent))
	require.NoError(t, strictJSON(submissionBody, &submissionEvent))
	assert.Equal(t, "upload-started", uploadEvent.Kind)
	assert.Equal(t, "may-have-submitted", submissionEvent.Kind)

	uploadEvent.Kind = "may-have-submitted"
	uploadEvent.Evidence = bytes.Clone(submissionEvent.Evidence)
	misorderedUpload, err := encodeAttemptEvent(uploadEvent)
	require.NoError(t, err)
	misorderedUploadDigest := domainHash("systems.lamb.dottie.publication-attempt-event.v1", misorderedUpload)
	submissionEvent.Kind = "upload-started"
	submissionEvent.Evidence = nil
	submissionEvent.PreviousDigest = bytes.Clone(misorderedUploadDigest[:])
	misorderedSubmission, err := encodeAttemptEvent(submissionEvent)
	require.NoError(t, err)
	misorderedSubmissionDigest := domainHash("systems.lamb.dottie.publication-attempt-event.v1", misorderedSubmission)
	_, err = store.db.ExecContext(
		ctx,
		"UPDATE attempt_events SET body=?,digest=? WHERE attempt_id=? AND ordinal=2",
		misorderedUpload,
		misorderedUploadDigest[:],
		attempt.ID[:],
	)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"UPDATE attempt_events SET body=?,digest=? WHERE attempt_id=? AND ordinal=3",
		misorderedSubmission,
		misorderedSubmissionDigest[:],
		attempt.ID[:],
	)
	require.NoError(t, err)
	assertAttemptLogicalBytesExact(t, store, attempt.ID)
	corruptRows := readAttemptLogicalRows(t, store)
	_, _, err = store.Load(ctx)
	requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
	assert.Equal(t, corruptRows, readAttemptLogicalRows(t, store))
	var attemptEvents int
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_events WHERE attempt_id=?", attempt.ID[:]).
			Scan(&attemptEvents),
	)
	assert.Equal(t, 3, attemptEvents)
}

func TestPublicationAttemptJournalAcceptsRepeatedUploadAndRolledBackSubmission(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitPreparationForFaultTest(t, store, candidate, empty, review)
	var eventCount int
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_events WHERE attempt_id=?", attempt.ID[:]).
			Scan(&eventCount),
	)
	assert.Equal(t, 2, eventCount)
	repeatProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, empty, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, repeatProposal.StateToken, empty, review, repeatProposal.Confirmation)
	require.NoError(t, err)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_events WHERE attempt_id=?", attempt.ID[:]).
			Scan(&eventCount),
	)
	assert.Equal(t, 2, eventCount)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, loaded.Lifecycle)
	before := readAttemptLogicalRows(t, store)
	candidateBefore, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, empty, review)
	require.NoError(t, err)
	installDeferredAttemptCommitFailure(
		t,
		store,
		"CREATE TEMP TRIGGER fail_projection_submission AFTER INSERT ON main.attempt_events WHEN NEW.kind='may-have-submitted' BEGIN INSERT INTO attempt_commit_child(id) VALUES(105); END",
	)
	material, err := store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		empty,
		review,
		submissionProposal.Confirmation,
	)
	requireErrorMetadata(t, err, ErrStorage, StageDispatch, ReasonCommitUnknown)
	assert.Equal(t, SubmissionMaterial{}, material)
	assert.True(t, store.needsReadback)
	_, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.False(t, store.needsReadback)
	rolledBack, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, rolledBack.Lifecycle)
	assert.Equal(t, before, readAttemptLogicalRows(t, store))
	candidateAfter, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, candidateBefore, candidateAfter)
	removeDeferredAttemptCommitFailure(t, store, "fail_projection_submission")
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	_, present, err = reopened.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	loaded, err = reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, loaded.Lifecycle)
	fresh, err := reopened.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, empty, review)
	require.NoError(t, err)
	material, err = reopened.BeginSubmission(ctx, attempt.ID, fresh.StateToken, empty, review, fresh.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, candidate.SnapshotRecord, material.SnapshotRecord)
	loaded, err = reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptMayHaveSubmitted, loaded.Lifecycle)
	assert.Equal(t, OutcomeUnresolved, loaded.Outcome)
}

func TestPublicationAttemptCorruptTerminalEvidenceRefusesReadback(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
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
	_, err = store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"UPDATE attempt_evidence SET digest=zeroblob(32) WHERE attempt_id=? AND role='outcome'",
		attempt.ID[:],
	)
	require.NoError(t, err)
	_, _, err = store.Load(ctx)
	requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
}

func hexID(id [16]byte) string {
	const digits = "0123456789abcdef"
	var encoded [32]byte
	for index, value := range id {
		encoded[index*2] = digits[value>>4]
		encoded[index*2+1] = digits[value&0x0f]
	}
	return string(encoded[:])
}

type oracleBinding struct {
	AccountDID string `json:"accountDid"`
	Backend    string `json:"backend"`
	Repository string `json:"repository"`
	Vault      []byte `json:"vault"`
	Profile    string `json:"profile"`
}
type oraclePolicy struct {
	Revision  string `json:"revision"`
	Identity  []byte `json:"identity"`
	OwnerOnly bool   `json:"ownerOnly"`
}
type oracleContext struct {
	RepositoryRevision string        `json:"repositoryRevision"`
	RepositoryDigest   []byte        `json:"repositoryDigest"`
	Policy             *oraclePolicy `json:"policy"`
}
type oracleReference struct {
	Key      string `json:"key"`
	CID      []byte `json:"cid"`
	Sequence uint64 `json:"sequence"`
}
type oracleFloorCore struct {
	Version           uint32               `json:"version"`
	DatabaseID        []byte               `json:"databaseId"`
	Revision          uint64               `json:"revision"`
	Generation        uint64               `json:"generation"`
	Provenance        string               `json:"provenance"`
	AnchorCID         []byte               `json:"anchorCid"`
	Binding           oracleBinding        `json:"binding"`
	SuppliedContext   oracleContext        `json:"suppliedContext"`
	Head              []byte               `json:"head"`
	SnapshotKey       string               `json:"snapshotKey"`
	Sequence          uint64               `json:"sequence"`
	PublicationID     []byte               `json:"publicationId"`
	RecordCID         []byte               `json:"recordCid"`
	Segments          []segmentSummaryWire `json:"segments"`
	ObservationDigest []byte               `json:"observationDigest"`
}
type oracleFloor struct {
	Version             uint32               `json:"version"`
	DatabaseID          []byte               `json:"databaseId"`
	Revision            uint64               `json:"revision"`
	Generation          uint64               `json:"generation"`
	Provenance          string               `json:"provenance"`
	AnchorCID           []byte               `json:"anchorCid"`
	Binding             oracleBinding        `json:"binding"`
	SuppliedContext     oracleContext        `json:"suppliedContext"`
	Head                []byte               `json:"head"`
	SnapshotKey         string               `json:"snapshotKey"`
	Sequence            uint64               `json:"sequence"`
	PublicationID       []byte               `json:"publicationId"`
	RecordCID           []byte               `json:"recordCid"`
	Segments            []segmentSummaryWire `json:"segments"`
	ObservationDigest   []byte               `json:"observationDigest"`
	AcceptedEventDigest []byte               `json:"acceptedEventDigest"`
}
type oracleLimits struct {
	SuppliedSnapshotCount uint32 `json:"suppliedSnapshotCount"`
	SuppliedTotalBytes    uint64 `json:"suppliedTotalBytes"`
	SuppliedContextBytes  uint32 `json:"suppliedContextBytes"`
	MaxLineageLinks       uint32 `json:"maxLineageLinks"`
	CacheRecordCount      uint32 `json:"cacheRecordCount"`
	CacheObservationCount uint32 `json:"cacheObservationCount"`
	CacheLogicalBytes     uint64 `json:"cacheLogicalBytes"`
	AcceptedRecordCount   uint32 `json:"acceptedRecordCount"`
	AcceptedEventCount    uint32 `json:"acceptedEventCount"`
	AcceptedLogicalBytes  uint64 `json:"acceptedLogicalBytes"`
	HistoryPageEvents     uint32 `json:"historyPageEvents"`
	HistoryEvidenceBytes  uint64 `json:"historyEvidenceBytes"`
}
type oracleObservation struct {
	Version           uint32        `json:"version"`
	Origin            oracleBinding `json:"origin"`
	SuppliedContext   oracleContext `json:"suppliedContext"`
	Head              []byte        `json:"head"`
	SuppliedSetDigest []byte        `json:"suppliedSetDigest"`
}
type oracleEvent struct {
	Version           uint32            `json:"version"`
	Mode              string            `json:"mode"`
	Reason            string            `json:"reason"`
	OldFloor          *oracleFloor      `json:"oldFloor"`
	NewFloor          oracleFloorCore   `json:"newFloor"`
	Trace             []oracleReference `json:"trace"`
	Stop              string            `json:"stop"`
	ObservationDigest []byte            `json:"observationDigest"`
	SuppliedSetDigest []byte            `json:"suppliedSetDigest"`
}
type oracleState struct {
	Version    uint32        `json:"version"`
	DatabaseID []byte        `json:"databaseId"`
	Revision   uint64        `json:"revision"`
	Generation uint64        `json:"generation"`
	Binding    oracleBinding `json:"binding"`
	Limits     oracleLimits  `json:"limits"`
	Floor      *oracleFloor  `json:"floor"`
}
type oracleConsent struct {
	Version           uint32            `json:"version"`
	DatabaseID        []byte            `json:"databaseId"`
	Binding           oracleBinding     `json:"binding"`
	Mode              string            `json:"mode"`
	OldFloor          *oracleFloor      `json:"oldFloor"`
	StateToken        []byte            `json:"stateToken"`
	ObservationDigest []byte            `json:"observationDigest"`
	Trace             []oracleReference `json:"trace"`
	Stop              string            `json:"stop"`
	Reason            string            `json:"reason"`
	Warning           string            `json:"warning"`
}

func TestPrivateWireIndependentTokenOracles(t *testing.T) {
	binding := Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    BackendSpaces,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx/systems.lamb.dottie.vaultSnapshotV2/record",
	}
	for i := range binding.Vault {
		binding.Vault[i] = byte(i + 1)
	}
	ctx := SuppliedContext{
		RepositoryRevision: "r<>&",
		RepositoryDigest:   []byte{0, 1, 2, 255},
		Policy:             &Policy{Revision: "p<>&", Identity: []byte{4, 5, 6, 7}, OwnerOnly: true},
	}
	set := [32]byte{
		0x89,
		0xf3,
		0x1e,
		0x35,
		0xa0,
		0x20,
		0x74,
		0xe8,
		0xdb,
		0x7c,
		0xf6,
		0x06,
		0x2b,
		0x8f,
		0x4e,
		0x5c,
		0x3f,
		0x9a,
		0xb8,
		0x8c,
		0x5e,
		0x7e,
		0xc3,
		0x4b,
		0x5f,
		0xfc,
		0x74,
		0xd4,
		0x64,
		0xad,
		0xce,
		0x7b,
	}
	obsBody := oracleJSON(
		t,
		oracleObservation{
			Version:           1,
			Origin:            oracleBind(binding),
			SuppliedContext:   oracleCtx(ctx),
			Head:              []byte{1, 2, 3, 4},
			SuppliedSetDigest: bytes.Clone(set[:]),
		},
	)
	obsExpected := oracleHash("systems.lamb.dottie.local-observation.v1", obsBody)
	obsActual, err := makeObservationDigest(binding, ctx, []byte{1, 2, 3, 4}, set)
	require.NoError(t, err)
	assert.Equal(t, obsExpected, obsActual)
	var dbid [32]byte
	var pubid [16]byte
	var oldDigest, oldEvent [32]byte
	var cid, blob [32]byte
	for i := range dbid {
		dbid[i] = byte(i)
	}
	for i := range pubid {
		pubid[i] = byte(i + 32)
	}
	for i := range oldDigest {
		oldDigest[i] = byte(i + 64)
		oldEvent[i] = byte(i + 96)
	}
	for i := range cid {
		cid[i] = byte(i + 128)
		blob[i] = byte(i + 160)
	}
	old := Floor{
		DatabaseID:      dbid,
		Revision:        7,
		Generation:      2,
		Provenance:      ProvenanceFirst,
		AnchorCID:       []byte{1, 2, 3},
		Binding:         binding,
		SuppliedContext: ctx,
		Head:            []byte{0, 1, 2},
		SnapshotKey:     "0000000000000001",
		Sequence:        1,
		PublicationID:   pubid,
		RecordCID:       bytes.Clone(cid[:]),
		Segments: []SegmentSummary{{
			TargetID: "files", Form: PayloadFormPacked, BlobCID: bytes.Clone(blob[:]), BlobSize: 123,
		}},
		ObservationDigest:   oldDigest,
		AcceptedEventDigest: oldEvent,
	}
	stateBody := oracleJSON(
		t,
		oracleState{
			Version:    1,
			DatabaseID: bytes.Clone(dbid[:]),
			Revision:   7,
			Generation: 2,
			Binding:    oracleBind(binding),
			Limits:     oracleLimitsFrom(DefaultLimits()),
			Floor:      oracleFloorFrom(&old),
		},
	)
	stateExpected := oracleHash("systems.lamb.dottie.local-publication-state.v1", stateBody)
	stateActual, err := makeStateToken(dbid, 7, 2, binding, DefaultLimits(), &old)
	require.NoError(t, err)
	assert.Equal(t, stateExpected, stateActual)
	newFloor := old
	newFloor.Revision = 8
	newFloor.Head = []byte{9, 8, 7}
	newFloor.SuppliedContext = cloneContext(ctx)
	newFloor.ObservationDigest = obsActual
	newFloor.AcceptedEventDigest = [32]byte{}
	trace := []RecordReference{{Key: "0000000000000001", CID: []byte{1, 0x71, 1}, Sequence: 1}}
	eventBody := oracleJSON(
		t,
		oracleEvent{
			Version:           1,
			Mode:              string(ModeReplaceFloor),
			Reason:            string(ReasonFork),
			OldFloor:          oracleFloorFrom(&old),
			NewFloor:          oracleCoreFrom(newFloor),
			Trace:             oracleRefs(trace),
			Stop:              "fork",
			ObservationDigest: bytes.Clone(obsActual[:]),
			SuppliedSetDigest: bytes.Clone(set[:]),
		},
	)
	_ = oracleHash
	productionEvent, err := makeEventBody(ModeReplaceFloor, ReasonFork, &old, newFloor, trace, "fork", obsActual, set)
	require.NoError(t, err)
	assert.Equal(t, eventBody, productionEvent)
	confirmationBody := oracleJSON(
		t,
		oracleConsent{
			Version:           1,
			DatabaseID:        bytes.Clone(dbid[:]),
			Binding:           oracleBind(binding),
			Mode:              string(ModeReplaceFloor),
			OldFloor:          oracleFloorFrom(&old),
			StateToken:        bytes.Clone(stateActual[:]),
			ObservationDigest: bytes.Clone(obsActual[:]),
			Trace:             oracleRefs(trace),
			Stop:              "fork",
			Reason:            string(ReasonFork),
			Warning:           WarningReplacement,
		},
	)
	confirmationExpected := oracleHash("systems.lamb.dottie.local-publication-consent.v1", confirmationBody)
	confirmationActual, err := makeConfirmation(
		dbid,
		binding,
		ModeReplaceFloor,
		&old,
		stateActual,
		obsActual,
		trace,
		"fork",
		ReasonFork,
		WarningReplacement,
	)
	require.NoError(t, err)
	assert.Equal(t, confirmationExpected, confirmationActual)
}

func oracleJSON(t *testing.T, value any) []byte {
	t.Helper()
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	require.NoError(t, e.Encode(value))
	return bytes.Clone(bytes.TrimSuffix(out.Bytes(), []byte{'\n'}))
}
func oracleHash(domain string, preimage []byte) [32]byte {
	input := make([]byte, 0, len(domain)+1+len(preimage))
	input = append(input, domain...)
	input = append(input, 0)
	input = append(input, preimage...)
	return sha256.Sum256(input)
}
func oracleBind(b Binding) oracleBinding {
	return oracleBinding{b.AccountDID, string(b.Backend), b.Repository, bytes.Clone(b.Vault[:]), storageProfile}
}
func oracleCtx(c SuppliedContext) oracleContext {
	o := oracleContext{RepositoryRevision: c.RepositoryRevision, RepositoryDigest: bytes.Clone(c.RepositoryDigest)}
	if c.Policy != nil {
		o.Policy = &oraclePolicy{c.Policy.Revision, bytes.Clone(c.Policy.Identity), c.Policy.OwnerOnly}
	}
	return o
}
func oracleCoreFrom(f Floor) oracleFloorCore {
	return oracleFloorCore{
		3,
		bytes.Clone(f.DatabaseID[:]),
		f.Revision,
		f.Generation,
		string(f.Provenance),
		bytes.Clone(f.AnchorCID),
		oracleBind(f.Binding),
		oracleCtx(f.SuppliedContext),
		bytes.Clone(f.Head),
		f.SnapshotKey,
		f.Sequence,
		bytes.Clone(f.PublicationID[:]),
		bytes.Clone(f.RecordCID),
		segmentSummariesToWire(f.Segments),
		bytes.Clone(f.ObservationDigest[:]),
	}
}
func oracleFloorFrom(f *Floor) *oracleFloor {
	if f == nil {
		return nil
	}
	c := oracleCoreFrom(*f)
	return &oracleFloor{
		c.Version,
		c.DatabaseID,
		c.Revision,
		c.Generation,
		c.Provenance,
		c.AnchorCID,
		c.Binding,
		c.SuppliedContext,
		c.Head,
		c.SnapshotKey,
		c.Sequence,
		c.PublicationID,
		c.RecordCID,
		c.Segments,
		c.ObservationDigest,
		bytes.Clone(f.AcceptedEventDigest[:]),
	}
}
func oracleLimitsFrom(l Limits) oracleLimits {
	return oracleLimits(l)
}
func oracleRefs(refs []RecordReference) []oracleReference {
	out := make([]oracleReference, 0, len(refs))
	for _, r := range refs {
		out = append(out, oracleReference{r.Key, bytes.Clone(r.CID), r.Sequence})
	}
	return out
}

func TestSharedPayloadCapacityPreflightUsesTransactionWithoutDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	f := newFixture(t, BackendPublicRepo)
	store, directory := newStore(t, f)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })

	var root unix.Stat_t
	require.NoError(t, unix.Fstat(store.db.RootFD(), &root))
	require.Equal(t, uint32(os.Geteuid()), root.Uid)
	require.Equal(t, uint32(unix.S_IFDIR|0o700), root.Mode&uint32(unix.S_IFMT|0o777))
	require.Equal(t, -1, store.payloadFD)
	requirePayloadDirectoryAbsent(t, directory)

	tx, restore := beginSharedCustodyTransaction(t, ctx, store)
	before, err := sharedCustodyLogicalRows(ctx, tx)
	require.NoError(t, err)
	require.Empty(t, before["payload_objects"])
	require.Empty(t, before["active_floor"])
	name := payloadBasename([]byte("small capacity probe"))
	err = store.checkPayloadCapacityWithQueryer(ctx, tx, name, 1, false)
	require.NoError(t, err)
	assert.Equal(t, -1, store.payloadFD)
	assertSharedCustodyPayloadDirectoryAbsent(t, directory)
	after, snapshotErr := sharedCustodyLogicalRows(ctx, tx)
	require.NoError(t, snapshotErr)
	if snapshotErr == nil {
		assert.True(t, reflect.DeepEqual(before, after))
	}

	restore()
	require.NoError(t, tx.Rollback())
}

func TestSharedPayloadPersistenceUsesTransactionAndPreservesReuse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	candidate := attemptCandidate(f, 0)
	blob := blobForCandidate(t, candidate)
	name := payloadBasename(acceptedPayload(candidate))
	require.NoError(t, publication.VerifyPayload(acceptedPayload(candidate), blob))
	_, err := publication.DecodePayload(acceptedPayload(candidate), blob)
	require.NoError(t, err)
	canonicalName, err := payloadBasenameFromCID(blob.CID)
	require.NoError(t, err)
	require.Equal(t, name, canonicalName)

	store, directory := newStore(t, f)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	require.Equal(t, -1, store.payloadFD)
	requirePayloadDirectoryAbsent(t, directory)

	tx, restore := beginSharedCustodyTransaction(t, ctx, store)
	before, err := sharedCustodyLogicalRows(ctx, tx)
	require.NoError(t, err)
	require.Empty(t, before["payload_objects"])
	require.Empty(t, before["publication_attempts"])
	require.Empty(t, before["attempt_payload_refs"])
	require.Empty(t, before["retained_publications"])
	freshName, freshBytes, persistErr := store.persistPayload(ctx, tx, acceptedPayload(candidate), blob, name)
	require.NoError(t, persistErr)
	assert.Equal(t, name, freshName)
	assert.True(t, bytes.Equal(acceptedPayload(candidate), freshBytes))
	assert.GreaterOrEqual(t, store.payloadFD, 0)
	freshDevice, freshInode := assertSharedCustodyPayloadFile(
		t,
		filepath.Join(directory, payloadDirectoryName, name),
		acceptedPayload(candidate),
	)

	orphanName, orphanBytes, orphanErr := store.persistPayload(ctx, tx, acceptedPayload(candidate), blob, name)
	require.NoError(t, orphanErr)
	assert.Equal(t, name, orphanName)
	assert.Nil(t, orphanBytes)
	orphanDevice, orphanInode := assertSharedCustodyPayloadFile(
		t,
		filepath.Join(directory, payloadDirectoryName, name),
		acceptedPayload(candidate),
	)
	assert.Equal(t, freshDevice, orphanDevice)
	assert.Equal(t, freshInode, orphanInode)
	after, snapshotErr := sharedCustodyLogicalRows(ctx, tx)
	require.NoError(t, snapshotErr)
	if snapshotErr == nil {
		assert.True(t, reflect.DeepEqual(before, after))
	}
	restore()
	require.NoError(t, tx.Rollback())
	assertNoSharedCustodyPublicPosition(t, ctx, store)

	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	require.Equal(t, proposal.AttemptID, attempt.ID)
	assertSharedCustodyPayloadFile(t, filepath.Join(directory, payloadDirectoryName, name), acceptedPayload(candidate))

	catalogTx, restoreCatalog := beginSharedCustodyTransaction(t, ctx, store)
	catalogBefore, err := sharedCustodyLogicalRows(ctx, catalogTx)
	require.NoError(t, err)
	require.Len(t, catalogBefore["payload_objects"], 1)
	require.Len(t, catalogBefore["publication_attempts"], 1)
	require.Len(t, catalogBefore["attempt_payload_refs"], 1)
	require.GreaterOrEqual(t, store.payloadFD, 0)
	capacityErr := store.checkPayloadCapacityWithQueryer(ctx, catalogTx, name, blob.Size, false)
	require.NoError(t, capacityErr)
	catalogName, catalogBytes, catalogErr := store.persistPayload(
		ctx,
		catalogTx,
		acceptedPayload(candidate),
		blob,
		name,
	)
	require.NoError(t, catalogErr)
	assert.Equal(t, name, catalogName)
	assert.Nil(t, catalogBytes)
	catalogDevice, catalogInode := assertSharedCustodyPayloadFile(
		t,
		filepath.Join(directory, payloadDirectoryName, name),
		acceptedPayload(candidate),
	)
	assert.Equal(t, freshDevice, catalogDevice)
	assert.Equal(t, freshInode, catalogInode)
	catalogAfter, catalogSnapshotErr := sharedCustodyLogicalRows(ctx, catalogTx)
	require.NoError(t, catalogSnapshotErr)
	if catalogSnapshotErr == nil {
		assert.True(t, reflect.DeepEqual(catalogBefore, catalogAfter))
	}
	restoreCatalog()
	require.NoError(t, catalogTx.Rollback())

	loaded, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(candidate.SnapshotRecord, loaded.SnapshotRecord))
	assert.True(t, bytes.Equal(candidate.HeadRecord, loaded.HeadRecord))
	assert.True(t, bytes.Equal(acceptedPayload(candidate), acceptedPayload(loaded)))
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.False(t, present)
	assert.Equal(t, Floor{}, floor)
}

func TestSharedPayloadPersistenceRejectsInvalidInputBeforeFilesystem(t *testing.T) {
	for _, caseName := range []string{"size-mismatch", "unsupported-cid", "wrong-cid-name", "wrong-name", "correct-cid-malformed-packed"} {
		t.Run(caseName, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			candidate := attemptCandidate(f, 0)
			payload := bytes.Clone(acceptedPayload(candidate))
			blob := blobForCandidate(t, candidate)
			name := payloadBasename(payload)
			require.NotEmpty(t, payload)
			require.Equal(t, uint64(len(payload)), blob.Size)
			require.NoError(t, publication.VerifyPayload(payload, blob))
			_, err := publication.DecodePayload(payload, blob)
			require.NoError(t, err)
			canonicalName, err := payloadBasenameFromCID(blob.CID)
			require.NoError(t, err)
			require.Equal(t, name, canonicalName)

			switch caseName {
			case "size-mismatch":
				blob.Size++
			case "unsupported-cid":
				unsupportedCID, cidErr := publication.RecordCID(candidate.SnapshotRecord)
				require.NoError(t, cidErr)
				_, nameErr := payloadBasenameFromCID(unsupportedCID)
				require.Error(t, nameErr)
				blob = publication.BlobReference{CID: unsupportedCID, Size: uint64(len(payload))}
			case "wrong-cid-name":
				otherPayload := []byte("different small synthetic blob")
				wrongCID, cidErr := publication.RawPayloadCID(otherPayload)
				require.NoError(t, cidErr)
				wrongName, nameErr := payloadBasenameFromCID(wrongCID)
				require.NoError(t, nameErr)
				require.NotEqual(t, name, wrongName)
				blob = publication.BlobReference{CID: wrongCID, Size: uint64(len(payload))}
			case "wrong-name":
				name = payloadBasename([]byte("different canonical name"))
				require.True(t, validPayloadBasename(name))
				require.NotEqual(t, payloadBasename(payload), name)
			case "correct-cid-malformed-packed":
				payload = []byte("not a packed payload")
				cid, cidErr := publication.RawPayloadCID(payload)
				require.NoError(t, cidErr)
				blob = publication.BlobReference{CID: cid, Size: uint64(len(payload))}
				name, err = payloadBasenameFromCID(cid)
				require.NoError(t, err)
				require.Equal(t, payloadBasename(payload), name)
				require.NoError(t, publication.VerifyPayload(payload, blob))
				_, decodeErr := publication.DecodePayload(payload, blob)
				require.Error(t, decodeErr)
			default:
				require.FailNow(t, "unexpected invalid-payload case")
			}

			store, directory := newStore(t, f)
			t.Cleanup(func() { assert.NoError(t, store.Close()) })
			require.Equal(t, -1, store.payloadFD)
			requirePayloadDirectoryAbsent(t, directory)
			before, err := sharedCustodyLogicalRows(ctx, store.db)
			require.NoError(t, err)
			require.Empty(t, before["payload_objects"])
			require.Empty(t, before["publication_attempts"])
			require.Empty(t, before["attempt_payload_refs"])
			require.Empty(t, before["retained_publications"])
			assertNoSharedCustodyPublicPosition(t, ctx, store)

			gotName, gotBytes, persistErr := store.persistPayload(ctx, store.db, payload, blob, name)
			assert.Empty(t, gotName)
			assert.Nil(t, gotBytes)
			assert.Equal(t, -1, store.payloadFD)
			assertSharedCustodyPayloadDirectoryAbsent(t, directory)
			after, snapshotErr := sharedCustodyLogicalRows(ctx, store.db)
			require.NoError(t, snapshotErr)
			if snapshotErr == nil {
				assert.True(t, reflect.DeepEqual(before, after))
			}
			assertNoSharedCustodyPublicPosition(t, ctx, store)
			assert.ErrorIs(t, persistErr, errInvalidPayloadInput)
		})
	}
}

func beginSharedCustodyTransaction(t *testing.T, ctx context.Context, store *Store) (*sql.Tx, func()) {
	t.Helper()
	original := store.db.TestConn()
	var tx *sql.Tx
	var decoyDB *sql.DB
	restore := func() { store.db.SetTestConn(original) }
	t.Cleanup(func() {
		restore()
		if tx != nil {
			if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
				assert.NoError(t, err)
			}
		}
		if decoyDB != nil {
			assert.NoError(t, decoyDB.Close())
		}
	})

	var err error
	tx, err = original.BeginTx(ctx, nil)
	require.NoError(t, err)
	decoyDB, err = sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	decoyDB.SetMaxOpenConns(1)
	decoyConn, err := decoyDB.Conn(ctx)
	require.NoError(t, err)
	require.NoError(t, decoyConn.Close())
	store.db.SetTestConn(decoyConn)
	return tx, restore
}

func sharedCustodyLogicalRows(ctx context.Context, q queryer) (map[string][][]any, error) {
	tables := []struct {
		name    string
		columns string
		orderBy string
	}{
		{"store_meta", "*", "key"},
		{"cache_records", "*", "cid"},
		{"cache_observations", "*", "observation_id"},
		{"accepted_records", "*", "cid"},
		{"accepted_events", "*", "revision"},
		{"active_floor", "*", "singleton"},
		{"publication_attempts", "*", "attempt_id"},
		{"active_publication_attempt", "*", "singleton"},
		{"pending_genesis", "*", "singleton"},
		{"attempt_events", "*", "attempt_id,ordinal"},
		{"attempt_evidence", "*", "attempt_id,role"},
		{"payload_objects", "*", "blob_cid"},
		{"attempt_payload_refs", "*", "attempt_id"},
		{"retained_publications", "record_cid,attempt_id,sequence,segments,accepted_revision", "record_cid"},
		{"attempt_reservations", "*", "attempt_id"},
	}
	result := make(map[string][][]any, len(tables))
	for _, table := range tables {
		rows, err := q.QueryContext(ctx, "SELECT "+table.columns+" FROM "+table.name+" ORDER BY "+table.orderBy)
		if err != nil {
			return nil, err
		}
		columns, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		tableRows := make([][]any, 0)
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(values))
			for index := range values {
				destinations[index] = &values[index]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return nil, err
			}
			tableRows = append(tableRows, values)
		}
		rowsErr := rows.Err()
		closeErr := rows.Close()
		if rowsErr != nil {
			return nil, rowsErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		result[table.name] = tableRows
	}
	return result, nil
}

func requirePayloadDirectoryAbsent(t *testing.T, directory string) {
	t.Helper()
	_, err := os.Lstat(filepath.Join(directory, payloadDirectoryName))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func assertSharedCustodyPayloadDirectoryAbsent(t *testing.T, directory string) {
	t.Helper()
	_, err := os.Lstat(filepath.Join(directory, payloadDirectoryName))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func assertSharedCustodyPayloadFile(t *testing.T, path string, expected []byte) (uint64, uint64) {
	t.Helper()
	actual, err := observeAcceptedMaterialPayloadFile(path, len(expected))
	require.NoError(t, err)
	require.True(t, actual.Exists)
	assert.True(t, bytes.Equal(expected, actual.Bytes))
	assert.Equal(t, uint32(unix.S_IFREG|0o600), actual.Mode&uint32(unix.S_IFMT|0o777))
	assert.Equal(t, uint32(os.Geteuid()), actual.UID)
	assert.Equal(t, uint64(1), actual.Nlink)
	assert.Equal(t, int64(len(expected)), actual.Size)
	return actual.Device, actual.Inode
}

func assertNoSharedCustodyPublicPosition(t *testing.T, ctx context.Context, store *Store) {
	t.Helper()
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.Equal(t, Floor{}, floor)
	assert.False(t, present)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	assert.Empty(t, history.Events)
	assert.False(t, history.HasMore)
}

func TestPublicationAttemptLostFenceRequiresExactOccupiedKeyAndPredecessor(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	store, _ := newStore(t, f)
	defer store.Close()
	floorObservation := f.observation(1)
	first, err := store.Prepare(ctx, ModeFirstUse, floorObservation, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, floorObservation, f.payload, first.Confirmation)
	require.NoError(t, err)
	candidate := attemptCandidate(f, 1)
	view := attemptView(f, floorObservation, false)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, uploadProposal.StateToken, view, review, uploadProposal.Confirmation)
	require.NoError(t, err)
	submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		view,
		review,
		submissionProposal.Confirmation,
	)
	require.NoError(t, err)

	competingRecord, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	competingRecord.PublicationID[0] = 0x7f
	competingRecord.PublicationID[15] = 0x7e
	competingRaw, err := publication.EncodeSnapshot(competingRecord)
	require.NoError(t, err)
	competingCID, err := publication.RecordCID(competingRaw)
	require.NoError(t, err)
	competingHead, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          f.binding.Vault,
			PublicationSeq: 1,
			SnapshotCID:    competingCID,
		},
	)
	require.NoError(t, err)
	competingView := SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           ViewScopeWholeRepository,
		SuppliedContext: cloneContext(view.SuppliedContext),
		Head:            competingHead,
		Snapshots:       []SnapshotBlock{f.blocks[0], {Key: f.blocks[1].Key, Raw: competingRaw}},
	}
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, competingView)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, resolution.Outcome)
	assert.NotEqual(t, candidate.SnapshotRecord, competingRaw)
	abandon, err := store.PrepareAbandon(ctx, attempt.ID, &competingView)
	require.NoError(t, err)
	retired, err := store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, &competingView, abandon.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, retired.Outcome)
}

func TestPublicationAttemptCompetingGenesisUsesDifferentVaultOnlyForLostFence(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	otherVault := f.binding.Vault
	otherVault[0] ^= 0x20
	record := publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          otherVault,
		PublicationID:  [16]byte{0x42},
		PublicationSeq: 0,
		Parent:         []byte{},
		Segments: []publication.SnapshotSegment{{
			Target: fixturePackedTarget(), Form: publication.SegmentFormPacked,
			Blob: blobForCandidate(t, candidate),
		}},
	}
	otherRaw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	otherCID, err := publication.RecordCID(otherRaw)
	require.NoError(t, err)
	otherHead, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          otherVault,
			PublicationSeq: 0,
			SnapshotCID:    otherCID,
		},
	)
	require.NoError(t, err)
	competing := SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           ViewScopeWholeRepository,
		SuppliedContext: cloneContext(empty.SuppliedContext),
		Head:            otherHead,
		Snapshots:       []SnapshotBlock{{Key: f.blocks[0].Key, Raw: otherRaw}},
	}
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, competing)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, resolution.Outcome)
	assert.False(t, bytes.Equal(record.Vault[:], f.binding.Vault[:]))
	_, err = store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, competing)
	require.Error(t, err)
}

func TestSuppliedViewRejectsGapsAndWrongPredecessorBeforeOutcomeMutation(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	store, _ := newStore(t, f)
	defer store.Close()
	floorObservation := f.observation(1)
	first, err := store.Prepare(ctx, ModeFirstUse, floorObservation, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, floorObservation, f.payload, first.Confirmation)
	require.NoError(t, err)
	candidate := attemptCandidate(f, 1)
	view := attemptView(f, floorObservation, false)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, uploadProposal.StateToken, view, review, uploadProposal.Confirmation)
	require.NoError(t, err)
	submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		view,
		review,
		submissionProposal.Confirmation,
	)
	require.NoError(t, err)
	before, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)

	gapped := attemptView(f, f.observation(2), false)
	gapped.Snapshots = gapped.Snapshots[1:]
	_, err = store.ResolveAttempt(ctx, attempt.ID, before.StateDigest, gapped)
	require.ErrorIs(t, err, ErrInvalid)
	wrongParent := f.blocks[1]
	record, err := publication.DecodeSnapshot(wrongParent.Raw)
	require.NoError(t, err)
	record.Parent = bytes.Clone(proposal.CandidateRecordCID)
	wrongRaw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	wrongCID, err := publication.RecordCID(wrongRaw)
	require.NoError(t, err)
	wrongHead, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          f.binding.Vault,
			PublicationSeq: 1,
			SnapshotCID:    wrongCID,
		},
	)
	require.NoError(t, err)
	bad := SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           ViewScopeWholeRepository,
		SuppliedContext: cloneContext(view.SuppliedContext),
		Head:            wrongHead,
		Snapshots:       []SnapshotBlock{f.blocks[0], {Key: f.blocks[1].Key, Raw: wrongRaw}},
	}
	_, err = store.ResolveAttempt(ctx, attempt.ID, before.StateDigest, bad)
	require.ErrorIs(t, err, ErrInvalid)
	after, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, before.StateDigest, after.StateDigest)
}

func TestAttemptReadbackRejectsStoredSuffixBeyondLineageLimit(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	f.appendRecord(t, 2)
	positionLimits := DefaultLimits()
	positionLimits.MaxLineageLinks = 2
	store, directory := newStore(t, f, positionLimits)
	floorObservation := f.observation(1)
	first, err := store.Prepare(ctx, ModeFirstUse, floorObservation, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, floorObservation, f.payload, first.Confirmation)
	require.NoError(t, err)
	candidate := attemptCandidate(f, 1)
	preflight := attemptView(f, floorObservation, false)
	review := attemptReview()
	attempt := createAndSubmitSuccessor(t, store, f, candidate, preflight, review)
	conflict := competingSuccessorWithOneDescendant(t, f, preflight, candidate)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, conflict)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, resolution.Outcome)
	firstConflict, present, err := store.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	var proof firstConflictWire
	require.NoError(t, strictJSON(firstConflict.Evidence, &proof))
	assert.Len(t, proof.Proof.Suffix, 2)

	lowerLimits := positionLimits
	lowerLimits.MaxLineageLinks = 1
	encodedLimits, err := encodeLimits(lowerLimits)
	require.NoError(t, err)
	_, err = store.db.ExecContext(ctx, "UPDATE store_meta SET value=? WHERE key='limits'", encodedLimits)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	rejected, err := OpenWithLimits(directory, f.binding, lowerLimits)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonCorrupt)
	assert.Nil(t, rejected)
}

func competingSuccessorWithOneDescendant(
	t *testing.T,
	f fixture,
	preflight SuppliedRepositoryView,
	candidate CandidateInput,
) SuppliedRepositoryView {
	t.Helper()
	occupant, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	occupant.PublicationID = [16]byte{0x7d}
	occupantRaw, err := publication.EncodeSnapshot(occupant)
	require.NoError(t, err)
	occupantCID, err := publication.RecordCID(occupantRaw)
	require.NoError(t, err)
	descendant, err := publication.DecodeSnapshot(f.blocks[2].Raw)
	require.NoError(t, err)
	descendant.Parent = bytes.Clone(occupantCID)
	descendantRaw, err := publication.EncodeSnapshot(descendant)
	require.NoError(t, err)
	descendantCID, err := publication.RecordCID(descendantRaw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          descendant.Vault,
			PublicationSeq: descendant.PublicationSeq,
			SnapshotCID:    descendantCID,
		},
	)
	require.NoError(t, err)
	blocks := []SnapshotBlock{
		cloneSnapshotBlocks(f.blocks[:1])[0],
		{Key: candidate.SnapshotKey, Raw: occupantRaw},
		{Key: f.blocks[2].Key, Raw: descendantRaw},
	}
	return SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           preflight.Scope,
		SuppliedContext: cloneContext(preflight.SuppliedContext),
		Head:            head,
		Snapshots:       blocks,
	}
}

func TestAttemptLineageLimitAppliesToResolveAndDirectAbandon(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	f.appendRecord(t, 2)
	limits := DefaultLimits()
	limits.MaxLineageLinks = 1
	store, directory := openAttemptStoreWithLimits(t, f, limits)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	oneLink := attemptView(f, f.observation(2), false)
	twoLinks := attemptView(f, f.observation(3), false)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	beforeResolve := readAttemptLogicalRows(t, store)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, twoLinks)
	requireErrorMetadata(t, err, ErrLimit, StageInput, ReasonRecordSet)
	assert.Equal(t, AttemptResolution{}, resolution)
	assert.Equal(t, beforeResolve, readAttemptLogicalRows(t, store))

	resolution, err = store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, oneLink)
	require.NoError(t, err)
	assert.Equal(t, OutcomeSuperseded, resolution.Outcome)
	var proof attemptEvidenceWire
	require.NoError(t, strictJSON(resolution.Evidence, &proof))
	assert.Len(t, proof.Suffix, 2)
	beforeAbandon := readAttemptLogicalRows(t, store)
	proposal, err := store.PrepareAbandon(ctx, attempt.ID, &twoLinks)
	requireErrorMetadata(t, err, ErrLimit, StageInput, ReasonRecordSet)
	assert.Equal(t, AbandonProposal{}, proposal)
	assert.Equal(t, beforeAbandon, readAttemptLogicalRows(t, store))
	proposal, err = store.PrepareAbandon(ctx, attempt.ID, &oneLink)
	require.NoError(t, err)
	retired, err := store.AbandonAttempt(ctx, attempt.ID, proposal.StateToken, &twoLinks, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrLimit, StageInput, ReasonRecordSet)
	assert.Equal(t, Attempt{}, retired)
	assert.Equal(t, beforeAbandon, readAttemptLogicalRows(t, store))

	retired, err = store.AbandonAttempt(ctx, attempt.ID, proposal.StateToken, &oneLink, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
	assert.Equal(t, OutcomeSuperseded, retired.Outcome)
	payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
	beforePayload, err := os.ReadFile(payloadPath)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	reopened, err := OpenWithLimits(directory, f.binding, limits)
	require.NoError(t, err)
	defer reopened.Close()
	stored, err := reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, stored.Lifecycle)
	assert.Equal(t, OutcomeSuperseded, stored.Outcome)
	afterPayload, err := os.ReadFile(payloadPath)
	require.NoError(t, err)
	assert.Equal(t, beforePayload, afterPayload)
}

type retainedValidationFixture struct {
	store    *Store
	stored   storedAttempt
	snapshot publication.SnapshotRecord
	floor    Floor
	digest   []byte
}

func retainedValidationFloor(
	t *testing.T,
	store *Store,
	stored storedAttempt,
	snapshot publication.SnapshotRecord,
	head []byte,
	key string,
	revision uint64,
	digest []byte,
) Floor {
	t.Helper()
	floor := Floor{
		DatabaseID:        store.databaseID,
		Revision:          revision,
		Generation:        revision,
		Provenance:        ProvenanceFirst,
		AnchorCID:         bytes.Clone(stored.core.SnapshotCID),
		Binding:           store.binding,
		SuppliedContext:   SuppliedContext{RepositoryRevision: "revision-1", RepositoryDigest: []byte{1, 2, 3}},
		Head:              bytes.Clone(head),
		SnapshotKey:       key,
		Sequence:          snapshot.PublicationSeq,
		PublicationID:     snapshot.PublicationID,
		RecordCID:         bytes.Clone(stored.core.SnapshotCID),
		ObservationDigest: [32]byte{4, 5, 6},
	}
	copy(floor.AcceptedEventDigest[:], digest)
	floor.Segments = summariesOfRecord(snapshot.Segments)
	return floor
}

func newRetainedValidationFixture(t *testing.T, form PayloadForm) retainedValidationFixture {
	t.Helper()
	ctx := context.Background()
	var store *Store
	var stored storedAttempt
	var snapshot publication.SnapshotRecord
	var head []byte
	var key string
	switch form {
	case PayloadFormFileSet:
		fixtureValue := fileSetFixture(t)
		store, _ = newStore(t, fixture{t: t, binding: fixtureValue.binding})
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		attempt := stageFileSetAttempt(t, store, fixtureValue, fixtureValue.view(), attemptReview())
		loaded, err := store.loadStoredAttempt(ctx, store.db, attempt.ID, StageOpen)
		require.NoError(t, err)
		stored = loaded
		snapshot, err = publication.DecodeSnapshot(fixtureValue.raw)
		require.NoError(t, err)
		head = fixtureValue.head
		key = fixtureValue.key
	case PayloadFormPacked:
		f := newFixture(t, BackendPublicRepo)
		f.recordMIMEType = publication.SnapshotBlobMIMEType
		f.appendRecord(t, 0)
		store, _ = newStore(t, f)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		candidate := attemptCandidate(f, 0)
		view := attemptView(f, f.observation(1), true)
		review := attemptReview()
		proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
		require.NoError(t, err)
		created, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
		require.NoError(t, err)
		loaded, err := store.loadStoredAttempt(ctx, store.db, created.ID, StageOpen)
		require.NoError(t, err)
		stored = loaded
		snapshot, err = publication.DecodeSnapshot(candidate.SnapshotRecord)
		require.NoError(t, err)
		head = candidate.HeadRecord
		key = candidate.SnapshotKey
	default:
		require.FailNowf(t, "unsupported payload form", "%s", form)
	}
	require.Equal(t, form, attemptCoreForm(stored.core))
	digest := bytes.Repeat([]byte{0x11}, 32)
	floor := retainedValidationFloor(t, store, stored, snapshot, head, key, 1, digest)
	encodedFloor, err := encodeFloor(floor)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"INSERT INTO accepted_events(revision,mode,reason,stop,old_floor,new_floor,body,digest,logical_bytes) VALUES(1,'first-use','','first_use',NULL,?,'body',?,9)",
		encodedFloor,
		digest,
	)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"INSERT INTO accepted_records(cid,record_key,sequence,raw,logical_bytes) VALUES(?,?,?,?,?)",
		stored.core.SnapshotCID,
		key,
		int64(snapshot.PublicationSeq),
		bytes.Clone(stored.core.SnapshotRecord),
		int64(len(stored.core.SnapshotRecord)),
	)
	require.NoError(t, err)
	return retainedValidationFixture{
		store:    store,
		stored:   stored,
		snapshot: snapshot,
		floor:    floor,
		digest:   digest,
	}
}

func (f retainedValidationFixture) segmentBytes(t *testing.T, summaries []SegmentSummary) []byte {
	t.Helper()
	encoded, err := encodeSegmentSummaries(summaries)
	require.NoError(t, err)
	return encoded
}

func (f retainedValidationFixture) insertPacked(t *testing.T) {
	t.Helper()
	f.insertSegments(t, f.segmentBytes(t, summariesOfRecord(f.snapshot.Segments)))
}

func (f retainedValidationFixture) insertFileSet(t *testing.T, summaries []SegmentSummary) {
	t.Helper()
	f.insertSegments(t, f.segmentBytes(t, summaries))
}

func (f retainedValidationFixture) insertSegments(t *testing.T, encoded []byte) {
	t.Helper()
	_, err := f.store.db.ExecContext(
		context.Background(),
		"INSERT INTO retained_publications(record_cid,attempt_id,sequence,segments,accepted_revision) VALUES(?,?,?,?,1)",
		f.stored.core.SnapshotCID,
		f.stored.core.AttemptID,
		int64(f.snapshot.PublicationSeq),
		encoded,
	)
	require.NoError(t, err)
}

func retainedValidationColumnType(t *testing.T, store *Store, column string) string {
	t.Helper()
	var columnType string
	require.NoError(t, store.db.QueryRowContext(
		context.Background(),
		"SELECT typeof("+column+") FROM retained_publications",
	).Scan(&columnType))
	return columnType
}

func (f retainedValidationFixture) validate(t *testing.T) error {
	t.Helper()
	return f.store.validateRetainedPublication(context.Background(), f.store.db, f.stored, StageOpen)
}

func TestRetainedPublicationValidatorAcceptsBothPayloadForms(t *testing.T) {
	t.Run("packed", func(t *testing.T) {
		f := newRetainedValidationFixture(t, PayloadFormPacked)
		f.insertPacked(t)
		require.NoError(t, f.validate(t))
	})
	t.Run("file-set", func(t *testing.T) {
		f := newRetainedValidationFixture(t, PayloadFormFileSet)
		f.insertFileSet(t, summariesOfRecord(f.snapshot.Segments))
		require.NoError(t, f.validate(t))
	})
}

func TestRetainedPublicationValidatorRefusesCorruptFileSetPositions(t *testing.T) {
	mutate := func(summaries []SegmentSummary, change func(SegmentSummary) SegmentSummary) []SegmentSummary {
		out := cloneSegmentSummaries(summaries)
		out[0] = change(out[0])
		return out
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, f retainedValidationFixture) []SegmentSummary
	}{
		{
			name: "entry size differs from the snapshot",
			mutate: func(_ *testing.T, f retainedValidationFixture) []SegmentSummary {
				return mutate(summariesOfRecord(f.snapshot.Segments), func(summary SegmentSummary) SegmentSummary {
					summary.Entries[0].Size++
					return summary
				})
			},
		},
		{
			name: "entry cid differs from the snapshot",
			mutate: func(_ *testing.T, f retainedValidationFixture) []SegmentSummary {
				return mutate(summariesOfRecord(f.snapshot.Segments), func(summary SegmentSummary) SegmentSummary {
					summary.Entries[0].CID = append([]byte{0xff}, summary.Entries[0].CID...)
					return summary
				})
			},
		},
		{
			name: "entry path differs from the snapshot",
			mutate: func(_ *testing.T, f retainedValidationFixture) []SegmentSummary {
				return mutate(summariesOfRecord(f.snapshot.Segments), func(summary SegmentSummary) SegmentSummary {
					summary.Entries[0].Path = "elsewhere.lua"
					return summary
				})
			},
		},
		{
			name: "entry is missing",
			mutate: func(_ *testing.T, f retainedValidationFixture) []SegmentSummary {
				return mutate(summariesOfRecord(f.snapshot.Segments), func(summary SegmentSummary) SegmentSummary {
					summary.Entries = summary.Entries[:1]
					return summary
				})
			},
		},
		{
			name: "target differs from the snapshot",
			mutate: func(_ *testing.T, f retainedValidationFixture) []SegmentSummary {
				return mutate(summariesOfRecord(f.snapshot.Segments), func(summary SegmentSummary) SegmentSummary {
					summary.TargetID = "other"
					return summary
				})
			},
		},
		{
			name: "form disagrees with the snapshot",
			mutate: func(_ *testing.T, f retainedValidationFixture) []SegmentSummary {
				return mutate(summariesOfRecord(f.snapshot.Segments), func(summary SegmentSummary) SegmentSummary {
					summary.Form = PayloadFormSettings
					summary.Entries = nil
					summary.Settings = [32]byte{1}
					return summary
				})
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			f := newRetainedValidationFixture(t, PayloadFormFileSet)
			f.insertFileSet(t, testCase.mutate(t, f))
			requireErrorMetadata(t, f.validate(t), ErrSchema, StageOpen, ReasonCorrupt)
		})
	}
}

func TestRetainedPublicationValidatorRefusesCorruptPackedPositions(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, f retainedValidationFixture)
	}{
		{
			name: "packed blob cid differs from the attempt core",
			mutate: func(t *testing.T, f retainedValidationFixture) {
				summaries := summariesOfRecord(f.snapshot.Segments)
				summaries[0].BlobCID = append([]byte{0xff}, summaries[0].BlobCID...)
				f.insertSegments(t, f.segmentBytes(t, summaries))
			},
		},
		{
			name: "packed blob size differs from the attempt core",
			mutate: func(t *testing.T, f retainedValidationFixture) {
				summaries := summariesOfRecord(f.snapshot.Segments)
				summaries[0].BlobSize++
				f.insertSegments(t, f.segmentBytes(t, summaries))
			},
		},
		{
			name: "packed acceptance revision has no event",
			mutate: func(t *testing.T, f retainedValidationFixture) {
				f.insertPacked(t)
				_, err := f.store.db.ExecContext(
					context.Background(),
					"UPDATE retained_publications SET accepted_revision=2",
				)
				require.NoError(t, err)
			},
		},
		{
			name: "packed segments are stored as text",
			mutate: func(t *testing.T, f retainedValidationFixture) {
				_, err := f.store.db.ExecContext(
					context.Background(),
					"INSERT INTO retained_publications(record_cid,attempt_id,sequence,segments,accepted_revision) VALUES(?,?,?,?,1)",
					f.stored.core.SnapshotCID,
					f.stored.core.AttemptID,
					int64(f.snapshot.PublicationSeq),
					string(f.segmentBytes(t, summariesOfRecord(f.snapshot.Segments))),
				)
				require.NoError(t, err)
				require.Equal(t, "text", retainedValidationColumnType(t, f.store, "segments"))
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			f := newRetainedValidationFixture(t, PayloadFormPacked)
			testCase.mutate(t, f)
			requireErrorMetadata(t, f.validate(t), ErrSchema, StageOpen, ReasonCorrupt)
		})
	}
}

func TestFilesystemCanaryIsRedactedOnUnsafeSymlinkRefusal(t *testing.T) {
	root := filepath.Join(t.TempDir(), "filesystem-path-canary-7f3a")
	require.NoError(t, os.Mkdir(root, 0o700))
	target := filepath.Join(root, "target-name-canary-9a21")
	targetBytes := []byte("filesystem-target-content-canary")
	require.NoError(t, os.WriteFile(target, targetBytes, 0o600))
	info, err := os.Stat(target)
	require.NoError(t, err)
	targetMode := info.Mode().Perm()
	publicationPath := filepath.Join(root, "publication.db")
	require.NoError(t, os.Symlink(target, publicationPath))
	f := newFixture(t, BackendPublicRepo)
	require.Contains(t, root, "filesystem-path-canary-7f3a")
	require.Contains(t, target, "target-name-canary-9a21")
	store, err := Open(root, f.binding)
	require.Nil(t, store)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	assertErrorRedacted(
		t,
		err,
		"filesystem-path-canary-7f3a",
		"target-name-canary-9a21",
		"filesystem-target-content-canary",
	)
	after, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, targetBytes, after)
	afterInfo, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, targetMode, afterInfo.Mode().Perm())
	_, err = os.Lstat(filepath.Join(root, "publication.db.lock"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func assertErrorRedacted(t *testing.T, err error, canaries ...string) {
	t.Helper()
	require.Error(t, err)
	seen := map[error]bool{}
	var visit func(error, int)
	visit = func(node error, depth int) {
		require.Less(t, depth, 32)
		if node == nil {
			return
		}
		if comparableError(node) {
			if seen[node] {
				return
			}
			seen[node] = true
		}
		for _, rendered := range []string{node.Error(), fmt.Sprintf("%+v", node), fmt.Sprintf("%#v", node)} {
			for _, canary := range canaries {
				assert.NotContains(t, rendered, canary)
			}
		}
		if many, ok := node.(interface{ Unwrap() []error }); ok {
			for _, child := range many.Unwrap() {
				visit(child, depth+1)
			}
			return
		}
		if one, ok := node.(interface{ Unwrap() error }); ok {
			visit(one.Unwrap(), depth+1)
		}
	}
	visit(err, 0)
}

func comparableError(err error) bool {
	defer func() { _ = recover() }()
	_ = map[error]bool{err: true}
	return true
}

func TestMalformedCachedRecordReturnsClosedCorruptError(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	f.appendRecord(t, 2)
	store, _ := newStore(t, f)
	defer store.Close()
	initial := f.observation(1)
	proposal := prepareFirstUse(t, store, initial, f.payload)
	_, err := store.Accept(ctx, ModeFirstUse, proposal.StateToken, initial, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	bridge := f.observation(2)
	bridge.Snapshots = bridge.Snapshots[1:]
	_, err = store.RecordObservation(ctx, bridge)
	require.NoError(t, err)
	cid, err := publication.RecordCID(f.blocks[1].Raw)
	require.NoError(t, err)
	const canary = "private-cache-sequence-canary"
	_, err = store.db.ExecContext(ctx, "UPDATE cache_records SET sequence=? WHERE cid=?", canary, cid)
	require.NoError(t, err)
	candidate := f.observation(3)
	candidate.Snapshots = candidate.Snapshots[2:]
	_, err = store.Prepare(ctx, ModeAdvance, candidate, f.payload)
	requireErrorMetadata(t, err, ErrSchema, StagePrepare, ReasonCorrupt)
	assert.NotContains(t, err.Error(), canary)
	assert.NotContains(t, fmt.Sprintf("%+v", err), canary)
	for current := err; current != nil; current = errors.Unwrap(current) {
		assert.NotContains(t, current.Error(), canary)
	}
	assert.NoError(t, errors.Unwrap(errors.Unwrap(err)))
}

func TestCanceledPublicCallsExposeClosedStageAndSafeIdentity(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	observation := f.observation(1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := store.Load(ctx)
	requireErrorMetadata(t, err, ErrStorage, StageLoad, ReasonCanceled)
	require.ErrorIs(t, err, context.Canceled)
	_, err = store.RecordObservation(ctx, observation)
	requireErrorMetadata(t, err, ErrStorage, StageObserve, ReasonCanceled)
	require.ErrorIs(t, err, context.Canceled)
	_, err = store.Prepare(ctx, ModeFirstUse, observation, f.payload)
	requireErrorMetadata(t, err, ErrStorage, StagePrepare, ReasonCanceled)
	require.ErrorIs(t, err, context.Canceled)
	_, err = store.Accept(ctx, ModeFirstUse, [32]byte{}, observation, f.payload, [32]byte{})
	requireErrorMetadata(t, err, ErrStorage, StageAccept, ReasonCanceled)
	require.ErrorIs(t, err, context.Canceled)
	_, err = store.History(ctx, 0, 1)
	requireErrorMetadata(t, err, ErrStorage, StageHistory, ReasonCanceled)
	require.ErrorIs(t, err, context.Canceled)
	commitCtx, commitCancel := context.WithCancel(context.Background())
	err = store.withTx(commitCtx, StageAccept, func(*sql.Tx) error { commitCancel(); return nil })
	requireErrorMetadata(t, err, ErrStorage, StageAccept, ReasonCanceled)
	require.ErrorIs(t, err, context.Canceled)
	assert.NoError(t, errors.Unwrap(errors.Unwrap(err)))
}

func TestDeferredCommitFailureRequiresReadbackAndKeepsCommittedFloor(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	store, directory := newStore(t, f)
	defer store.Close()
	initial := f.observation(1)
	first := prepareFirstUse(t, store, initial, f.payload)
	old, err := store.Accept(ctx, ModeFirstUse, first.StateToken, initial, f.payload, first.Confirmation)
	require.NoError(t, err)
	for _, statement := range []string{"CREATE TEMP TABLE commit_probe_parent(id INTEGER PRIMARY KEY)", "CREATE TEMP TABLE commit_probe_child(id INTEGER REFERENCES commit_probe_parent(id) DEFERRABLE INITIALLY DEFERRED)", "CREATE TEMP TRIGGER commit_probe_failure AFTER INSERT ON main.accepted_events BEGIN INSERT INTO commit_probe_child(id) VALUES(new.revision); END"} {
		_, err = store.db.ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	candidate := f.observation(2)
	proposal, err := store.Prepare(ctx, ModeAdvance, candidate, f.payload)
	require.NoError(t, err)
	result, err := store.Accept(ctx, ModeAdvance, proposal.StateToken, candidate, f.payload, [32]byte{})
	requireErrorMetadata(t, err, ErrStorage, StageAccept, ReasonCommitUnknown)
	assert.Equal(t, Floor{}, result)
	assert.True(t, store.needsReadback)
	_, err = store.Prepare(ctx, ModeAdvance, candidate, f.payload)
	requireErrorMetadata(t, err, ErrStorage, StagePrepare, ReasonCommitUnknown)
	result, err = store.Accept(ctx, ModeAdvance, proposal.StateToken, candidate, f.payload, [32]byte{})
	requireErrorMetadata(t, err, ErrStorage, StageAccept, ReasonCommitUnknown)
	assert.Equal(t, Floor{}, result)
	readback, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, old, readback)
	assert.False(t, store.needsReadback)
	continued, err := store.Prepare(ctx, ModeAdvance, candidate, f.payload)
	require.NoError(t, err)
	assert.Equal(t, "joined", continued.Stop)
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	persisted, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, old, persisted)
}
