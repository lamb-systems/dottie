package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
	v1state "github.com/lamb-systems/dottie/internal/state"
)

func TestFirstConflictResolveRefreshReopenRepinRetireAndPayloadLoss(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	f.appendRecord(t, 2)
	store, directory := newStore(t, f)
	floorObservation := f.observation(1)
	first, err := store.Prepare(ctx, ModeFirstUse, floorObservation, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, floorObservation, f.payload, first.Confirmation)
	require.NoError(t, err)
	candidate := attemptCandidate(f, 1)
	preflight := attemptView(f, floorObservation, false)
	review := attemptReview()
	attempt := createAndSubmitSuccessor(t, store, f, candidate, preflight, review)

	h1 := competingSuccessorView(t, f, preflight, candidate, 0x41, []byte{0x51, 0x52, 0x53})
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, h1)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, resolution.Outcome)
	h1Conflict, present, err := store.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	require.NotEmpty(t, h1Conflict.Evidence)
	assert.Equal(t, h1.Head, h1Conflict.Head)
	assert.Equal(t, h1.Snapshots[len(h1.Snapshots)-1].Raw, h1Conflict.HeadRecord)
	assert.Equal(t, uint64(4), h1Conflict.HeadSequence)
	assert.Equal(t, "0000000000000004", h1Conflict.HeadKey)
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	beforeRefresh, present, err := reopened.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, h1Conflict.ID, beforeRefresh.ID)
	assert.Equal(t, h1Conflict.Evidence, beforeRefresh.Evidence)
	samePosition, err := reopened.ResolveAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, h1)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, samePosition.Outcome)

	rewind := competingSuccessorView(t, f, preflight, candidate, 0x41, []byte{0x51, 0x52})
	rewritten := competingSuccessorView(t, f, preflight, candidate, 0x41, []byte{0x61, 0x62, 0x63})
	substituted := competingSuccessorView(t, f, preflight, candidate, 0x71, []byte{0x72, 0x73, 0x74})
	for name, view := range map[string]SuppliedRepositoryView{"rewind": rewind, "rewritten-descendant": rewritten, "substituted-occupant": substituted} {
		t.Run(name, func(t *testing.T) {
			before := readAttemptLogicalRows(t, reopened)
			_, err := reopened.ResolveAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, view)
			requireErrorMetadata(t, err, ErrContinuity, StageResolve, ReasonCorrupt)
			assert.Equal(t, before, readAttemptLogicalRows(t, reopened))
		})
	}

	h2 := competingSuccessorView(t, f, preflight, candidate, 0x41, []byte{0x51, 0x52, 0x53, 0x54})
	refreshed, err := reopened.ResolveAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, h2)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, refreshed.Outcome)
	latest, present, err := reopened.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, h1Conflict.ID, latest.ID)
	assert.Equal(t, h1Conflict.Evidence, latest.Evidence)
	var latestOutcome []byte
	require.NoError(
		t,
		reopened.db.QueryRowContext(ctx, "SELECT body FROM attempt_evidence WHERE attempt_id=? AND role='outcome'", attempt.ID[:]).
			Scan(&latestOutcome),
	)
	var latestWire attemptEvidenceWire
	require.NoError(t, strictJSON(latestOutcome, &latestWire))
	assert.Len(t, latestWire.Suffix, 5)

	fork := forkGenesisObservation(t, f)
	repin, err := reopened.Prepare(ctx, ModeReplaceFloor, fork, f.payload)
	require.NoError(t, err)
	_, err = reopened.Accept(ctx, ModeReplaceFloor, repin.StateToken, fork, f.payload, repin.Confirmation)
	require.NoError(t, err)
	afterRepin, present, err := reopened.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, h1Conflict.ID, afterRepin.ID)
	abandon, err := reopened.PrepareAbandon(ctx, attempt.ID, &h2)
	require.NoError(t, err)
	retired, err := reopened.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, &h2, abandon.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
	var refs, reservations int
	require.NoError(
		t,
		reopened.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", attempt.ID[:]).
			Scan(&refs),
	)
	require.NoError(
		t,
		reopened.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_reservations WHERE attempt_id=?", attempt.ID[:]).
			Scan(&reservations),
	)
	assert.Zero(t, refs)
	assert.Zero(t, reservations)
	payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
	require.NoError(t, os.Remove(payloadPath))
	require.NoError(t, reopened.Close())

	final, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer final.Close()
	withoutPayload, present, err := final.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, h1Conflict.ID, withoutPayload.ID)
	assert.Equal(t, h1Conflict.Evidence, withoutPayload.Evidence)
	assert.Equal(t, h1.Head, withoutPayload.Head)
}

func TestFirstConflictDirectAbandonAndThreeRoleAdmission(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	positionLimits := DefaultLimits()
	positionLimits.SuppliedContextBytes = 512
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	slot := uint64(4096)
	reserve := 3*slot + 3*32

	underLimits := DefaultAttemptLimits()
	underLimits.EvidenceSlotBytes = slot
	underLimits.EvidenceBytes = reserve - 1
	under, underDirectory := openAttemptStoreWithAttemptLimits(t, f, positionLimits, underLimits)
	_, present, err := under.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	_, err = under.PrepareAttempt(ctx, candidate, empty, review)
	requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
	result, err := under.CreateAttempt(ctx, [32]byte{}, candidate, empty, review, [32]byte{})
	requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
	assert.Equal(t, Attempt{}, result)
	assertNoAttemptCustodyMutation(t, under, underDirectory)
	require.NoError(t, under.Close())

	exactLimits := DefaultAttemptLimits()
	exactLimits.EvidenceSlotBytes = slot
	exactLimits.EvidenceBytes = reserve
	exact, directory := openAttemptStoreWithAttemptLimits(t, f, positionLimits, exactLimits)
	attempt := createAndSubmitGenesis(t, exact, f, empty, candidate, review)
	absent, present, err := exact.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, FirstConflictEvidence{}, absent)
	conflict := competingGenesisView(t, f)
	proposal, err := exact.PrepareAbandon(ctx, attempt.ID, &conflict)
	require.NoError(t, err)
	retired, err := exact.AbandonAttempt(ctx, attempt.ID, proposal.StateToken, &conflict, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, retired.Outcome)
	assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
	var roles int
	require.NoError(
		t,
		exact.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_evidence WHERE attempt_id=?", attempt.ID[:]).
			Scan(&roles),
	)
	assert.Equal(t, 3, roles)
	first, present, err := exact.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, conflict.Head, first.Head)
	require.NoError(t, exact.Close())
	reopened, err := OpenWithOptions(directory, f.binding, attemptOpenOptions(positionLimits, exactLimits))
	require.NoError(t, err)
	defer reopened.Close()
	loaded, present, err := reopened.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, first.ID, loaded.ID)
	assert.Equal(t, first.Evidence, loaded.Evidence)
}

func TestFirstConflictInsertionAndEventFailuresRollbackTogether(t *testing.T) {
	for _, fault := range []struct {
		name string
		ddl  string
	}{
		{"first-conflict-insert", "CREATE TEMP TRIGGER fail_first_conflict BEFORE INSERT ON main.attempt_evidence WHEN NEW.role='first-conflict' BEGIN SELECT RAISE(ABORT,'first-conflict-canary'); END"},
		{"lost-event-insert", "CREATE TEMP TRIGGER fail_lost_event BEFORE INSERT ON main.attempt_events WHEN NEW.kind='outcome-lost-fence' BEGIN SELECT RAISE(ABORT,'lost-event-canary'); END"},
	} {
		t.Run(fault.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			f.appendRecord(t, 1)
			store, directory := newStore(t, f)
			floorObservation := f.observation(1)
			first, err := store.Prepare(ctx, ModeFirstUse, floorObservation, f.payload)
			require.NoError(t, err)
			_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, floorObservation, f.payload, first.Confirmation)
			require.NoError(t, err)
			candidate := attemptCandidate(f, 1)
			preflight := attemptView(f, floorObservation, false)
			review := attemptReview()
			attempt := createAndSubmitSuccessor(t, store, f, candidate, preflight, review)
			conflict := competingSuccessorView(t, f, preflight, candidate, 0x31, []byte{0x32})
			before := readAttemptLogicalRows(t, store)
			payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
			beforePayload, err := os.ReadFile(payloadPath)
			require.NoError(t, err)
			_, err = store.db.ExecContext(ctx, fault.ddl)
			require.NoError(t, err)
			result, err := store.ResolveAttempt(ctx, attempt.ID, stateDigestForAttempt(t, store, attempt.ID), conflict)
			requireErrorMetadata(t, err, ErrStorage, StageResolve, ReasonIO)
			assert.Equal(t, AttemptResolution{}, result)
			assert.NotContains(t, err.Error(), "-canary")
			assert.Equal(t, before, readAttemptLogicalRows(t, store))
			afterPayload, err := os.ReadFile(payloadPath)
			require.NoError(t, err)
			assert.Equal(t, beforePayload, afterPayload)
			loaded, err := store.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, OutcomeUnresolved, loaded.Outcome)
			_, err = store.db.ExecContext(
				ctx,
				"DROP TRIGGER "+map[string]string{"first-conflict-insert": "fail_first_conflict", "lost-event-insert": "fail_lost_event"}[fault.name],
			)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			absent, found, err := reopened.ReadFirstConflict(ctx, attempt.ID)
			require.NoError(t, err)
			assert.False(t, found)
			assert.Equal(t, FirstConflictEvidence{}, absent)
			resolution, err := reopened.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, conflict)
			require.NoError(t, err)
			assert.Equal(t, OutcomeLostFence, resolution.Outcome)
			_, found, err = reopened.ReadFirstConflict(ctx, attempt.ID)
			require.NoError(t, err)
			assert.True(t, found)
		})
	}
}

func TestFirstConflictDirectAbandonRetirementFailureRollsBackAllRecords(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	conflict := competingGenesisView(t, f)
	proposal, err := store.PrepareAbandon(ctx, attempt.ID, &conflict)
	require.NoError(t, err)
	before := readAttemptLogicalRows(t, store)
	payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
	beforePayload, err := os.ReadFile(payloadPath)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"CREATE TEMP TRIGGER fail_first_conflict_retirement BEFORE INSERT ON main.attempt_evidence WHEN NEW.role='retirement' BEGIN SELECT RAISE(ABORT,'first-conflict-retirement-canary'); END",
	)
	require.NoError(t, err)
	retired, err := store.AbandonAttempt(ctx, attempt.ID, proposal.StateToken, &conflict, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageAbandon, ReasonIO)
	assert.Equal(t, Attempt{}, retired)
	assert.NotContains(t, err.Error(), "-canary")
	assert.Equal(t, before, readAttemptLogicalRows(t, store))
	afterPayload, err := os.ReadFile(payloadPath)
	require.NoError(t, err)
	assert.Equal(t, beforePayload, afterPayload)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, OutcomeUnresolved, loaded.Outcome)
	_, found, err := store.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	assert.False(t, found)
	_, err = store.db.ExecContext(ctx, "DROP TRIGGER fail_first_conflict_retirement")
	require.NoError(t, err)
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	proposal, err = reopened.PrepareAbandon(ctx, attempt.ID, &conflict)
	require.NoError(t, err)
	retired, err = reopened.AbandonAttempt(ctx, attempt.ID, proposal.StateToken, &conflict, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, retired.Outcome)
	_, found, err = reopened.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	assert.True(t, found)
}

func TestFirstConflictReadbackRejectsMissingAndMisjoinedRows(t *testing.T) {
	for _, damage := range []string{"missing-role", "wrong-core", "wrong-event-id", "wrong-proof"} {
		t.Run(damage, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, _ := newStore(t, f)
			candidate := attemptCandidate(f, 0)
			empty := attemptView(f, f.observation(1), true)
			review := attemptReview()
			attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
			conflict := competingGenesisView(t, f)
			loaded, err := store.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			_, err = store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, conflict)
			require.NoError(t, err)
			var report, event []byte
			require.NoError(
				t,
				store.db.QueryRowContext(ctx, "SELECT body FROM attempt_evidence WHERE attempt_id=? AND role='first-conflict'", attempt.ID[:]).
					Scan(&report),
			)
			require.NoError(
				t,
				store.db.QueryRowContext(ctx, "SELECT body FROM attempt_events WHERE attempt_id=? AND kind='outcome-lost-fence'", attempt.ID[:]).
					Scan(&event),
			)
			switch damage {
			case "missing-role":
				_, err = store.db.ExecContext(
					ctx,
					"DELETE FROM attempt_evidence WHERE attempt_id=? AND role='first-conflict'",
					attempt.ID[:],
				)
				require.NoError(t, err)
			case "wrong-core":
				var wire firstConflictWire
				require.NoError(t, strictJSON(report, &wire))
				wire.CoreDigest[0] ^= 0x80
				report, err = canonicalJSON(wire)
				require.NoError(t, err)
				digest := domainHash("systems.lamb.dottie.publication-attempt-evidence.v1", report)
				_, err = store.db.ExecContext(
					ctx,
					"UPDATE attempt_evidence SET body=?,digest=? WHERE attempt_id=? AND role='first-conflict'",
					report,
					digest[:],
					attempt.ID[:],
				)
				require.NoError(t, err)
			case "wrong-event-id":
				var wire attemptEventWire
				require.NoError(t, strictJSON(event, &wire))
				wire.Evidence[0] ^= 0xff
				event, err = encodeAttemptEvent(wire)
				require.NoError(t, err)
				digest := domainHash("systems.lamb.dottie.publication-attempt-event.v1", event)
				_, err = store.db.ExecContext(
					ctx,
					"UPDATE attempt_events SET body=?,digest=? WHERE attempt_id=? AND kind='outcome-lost-fence'",
					event,
					digest[:],
					attempt.ID[:],
				)
				require.NoError(t, err)
			case "wrong-proof":
				var envelope firstConflictWire
				require.NoError(t, strictJSON(report, &envelope))
				envelope.Proof.Suffix[0].Raw[0] ^= 0x80
				report, err = canonicalJSON(envelope)
				require.NoError(t, err)
				reportDigest := domainHash("systems.lamb.dottie.publication-attempt-evidence.v1", report)
				reportID := domainHash("systems.lamb.dottie.publication-attempt-first-conflict.v1", report)
				_, err = store.db.ExecContext(
					ctx,
					"UPDATE attempt_evidence SET body=?,digest=? WHERE attempt_id=? AND role='first-conflict'",
					report,
					reportDigest[:],
					attempt.ID[:],
				)
				require.NoError(t, err)
				var eventWire attemptEventWire
				require.NoError(t, strictJSON(event, &eventWire))
				eventWire.Evidence = bytes.Clone(reportID[:])
				event, err = encodeAttemptEvent(eventWire)
				require.NoError(t, err)
				eventDigest := domainHash("systems.lamb.dottie.publication-attempt-event.v1", event)
				_, err = store.db.ExecContext(
					ctx,
					"UPDATE attempt_events SET body=?,digest=? WHERE attempt_id=? AND kind='outcome-lost-fence'",
					event,
					eventDigest[:],
					attempt.ID[:],
				)
				require.NoError(t, err)
			}
			_, _, err = store.ReadFirstConflict(ctx, attempt.ID)
			requireErrorMetadata(t, err, ErrSchema, StageHistory, ReasonCorrupt)
			require.NoError(t, store.Close())
		})
	}
}

func TestFirstConflictCannotBeCopiedToAnotherAttempt(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	first := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	conflict := competingGenesisView(t, f)
	proposal, err := store.PrepareAbandon(ctx, first.ID, &conflict)
	require.NoError(t, err)
	_, err = store.AbandonAttempt(ctx, first.ID, proposal.StateToken, &conflict, proposal.Confirmation)
	require.NoError(t, err)
	var body, digest []byte
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT body,digest FROM attempt_evidence WHERE attempt_id=? AND role='first-conflict'", first.ID[:]).
			Scan(&body, &digest),
	)

	secondCandidate := candidateWithPublicationID(t, candidate, [16]byte{0x73})
	secondProposal, err := store.PrepareAttempt(ctx, secondCandidate, empty, review)
	require.NoError(t, err)
	second, err := store.CreateAttempt(
		ctx,
		secondProposal.StateToken,
		secondCandidate,
		empty,
		review,
		secondProposal.Confirmation,
	)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"INSERT INTO attempt_evidence(attempt_id,role,body,digest) VALUES(?,'first-conflict',?,?)",
		second.ID[:],
		body,
		digest,
	)
	require.NoError(t, err)
	_, _, err = store.ReadFirstConflict(ctx, second.ID)
	requireErrorMetadata(t, err, ErrSchema, StageHistory, ReasonCorrupt)
}

func TestTerminalEvidenceRefreshRequiresExactSuffixPrefix(t *testing.T) {
	for _, transition := range []struct {
		name string
		from AttemptOutcome
		to   AttemptOutcome
	}{
		{"current-to-superseded", OutcomeCurrent, OutcomeSuperseded},
		{"superseded-extension", OutcomeSuperseded, OutcomeSuperseded},
		{"lost-fence-extension", OutcomeLostFence, OutcomeLostFence},
	} {
		t.Run(transition.name, func(t *testing.T) {
			old := attemptEvidenceWire{
				Version:           1,
				Role:              "outcome",
				AttemptedKey:      "0000000000000001",
				AttemptedRecord:   []byte("candidate"),
				PredecessorRecord: []byte("predecessor"),
				Suffix: []SnapshotBlock{
					{Key: "0000000000000001", Raw: []byte("first")},
					{Key: "0000000000000002", Raw: []byte("second")},
				},
				Outcome: string(transition.from),
			}
			if transition.from == OutcomeLostFence {
				old.AttemptedRecord = []byte("occupant")
				old.Suffix[0].Raw = []byte("occupant")
			}
			newer := old
			newer.Outcome = string(transition.to)
			newer.Suffix = append(
				cloneSnapshotBlocks(old.Suffix),
				SnapshotBlock{Key: "0000000000000003", Raw: []byte("third")},
			)
			oldBytes, err := encodeAttemptEvidence(old)
			require.NoError(t, err)
			newBytes, err := encodeAttemptEvidence(newer)
			require.NoError(t, err)
			assert.True(t, terminalEvidenceExtends(oldBytes, newBytes))
			short := old
			short.Suffix = short.Suffix[:1]
			shortBytes, err := encodeAttemptEvidence(short)
			require.NoError(t, err)
			assert.False(t, terminalEvidenceExtends(oldBytes, shortBytes))
			rewritten := newer
			rewritten.Suffix[1].Raw = []byte("rewritten")
			rewrittenBytes, err := encodeAttemptEvidence(rewritten)
			require.NoError(t, err)
			assert.False(t, terminalEvidenceExtends(oldBytes, rewrittenBytes))
		})
	}
}

func createAndSubmitSuccessor(
	t *testing.T,
	store *Store,
	_ fixture,
	candidate CandidateInput,
	preflight SuppliedRepositoryView,
	review LocalReviewContext,
) Attempt {
	t.Helper()
	ctx := context.Background()
	proposal, err := store.PrepareAttempt(ctx, candidate, preflight, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, preflight, review, proposal.Confirmation)
	require.NoError(t, err)
	upload, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, preflight, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, upload.StateToken, preflight, review, upload.Confirmation)
	require.NoError(t, err)
	submission, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, preflight, review)
	require.NoError(t, err)
	_, err = store.BeginSubmission(ctx, attempt.ID, submission.StateToken, preflight, review, submission.Confirmation)
	require.NoError(t, err)
	return attempt
}

func competingSuccessorView(
	t *testing.T,
	f fixture,
	preflight SuppliedRepositoryView,
	candidate CandidateInput,
	occupantID byte,
	descendantIDs []byte,
) SuppliedRepositoryView {
	t.Helper()
	occupant, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	occupant.PublicationID = [16]byte{}
	occupant.PublicationID[15] = occupantID
	occupantRaw, err := publication.EncodeSnapshot(occupant)
	require.NoError(t, err)
	last := SnapshotBlock{Key: candidate.SnapshotKey, Raw: occupantRaw}
	blocks := []SnapshotBlock{cloneSnapshotBlocks(f.blocks[:1])[0], last}
	for _, id := range descendantIDs {
		record, err := publication.DecodeSnapshot(last.Raw)
		require.NoError(t, err)
		lastCID, err := publication.RecordCID(last.Raw)
		require.NoError(t, err)
		record.PublicationSeq++
		record.Parent = lastCID
		record.PublicationID = [16]byte{}
		record.PublicationID[15] = id
		raw, err := publication.EncodeSnapshot(record)
		require.NoError(t, err)
		key, err := publication.SequenceKey(record.PublicationSeq)
		require.NoError(t, err)
		last = SnapshotBlock{Key: key, Raw: raw}
		blocks = append(blocks, last)
	}
	lastRecord, err := publication.DecodeSnapshot(last.Raw)
	require.NoError(t, err)
	lastCID, err := publication.RecordCID(last.Raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          lastRecord.Vault,
			PublicationSeq: lastRecord.PublicationSeq,
			SnapshotCID:    lastCID,
		},
	)
	require.NoError(t, err)
	return SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           preflight.Scope,
		SuppliedContext: cloneContext(preflight.SuppliedContext),
		Head:            head,
		Snapshots:       blocks,
	}
}

func TestPublicationReadAcceptedMaterialDoesNotBorrowActiveCandidatePayload(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	require.Len(t, f.blocks, 2)
	store, directory := newStore(t, f)
	defer store.Close()

	positionObservation := f.observation(1)
	positionProposal, err := store.Prepare(ctx, ModeFirstUse, positionObservation, f.payload)
	require.NoError(t, err)
	positionFloor, err := store.Accept(
		ctx,
		ModeFirstUse,
		positionProposal.StateToken,
		positionObservation,
		f.payload,
		positionProposal.Confirmation,
	)
	require.NoError(t, err)
	require.Equal(t, uint64(0), positionFloor.Sequence)

	candidate := attemptCandidate(f, 1)
	candidateView := attemptView(f, positionObservation, false)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, candidateView, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(
		ctx,
		proposal.StateToken,
		candidate,
		candidateView,
		review,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	require.Equal(t, AttemptPrepared, attempt.Lifecycle)
	require.Equal(t, OutcomeNotSubmitted, attempt.Outcome)
	require.Equal(t, AttemptSuccessor, attempt.Kind)
	require.Equal(t, proposal.AttemptID, attempt.ID)
	require.NotNil(t, attempt.CapturedFloor)
	require.Equal(t, positionFloor, *attempt.CapturedFloor)
	require.Equal(t, positionFloor.Revision, attempt.CapturedRevision)
	require.Equal(t, positionFloor.Generation, attempt.CapturedGeneration)

	candidateRecord, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	candidateCID, err := publication.RecordCID(candidate.SnapshotRecord)
	require.NoError(t, err)
	candidateBlob := blobForCandidate(t, candidate)
	require.Equal(t, positionFloor.RecordCID, candidateRecord.Parent)
	require.NotEqual(t, positionFloor.RecordCID, candidateCID)
	require.Equal(t, testBlobCID(positionFloor), candidateBlob.CID)
	require.Equal(t, testBlobSize(positionFloor), candidateBlob.Size)
	require.Equal(t, f.payload, acceptedPayload(candidate))
	require.NoError(t, publication.VerifyPayload(acceptedPayload(candidate), candidateBlob))
	_, err = publication.DecodePayload(acceptedPayload(candidate), candidateBlob)
	require.NoError(t, err)

	before := observeAcceptedMaterialActiveCandidate(
		t,
		store,
		directory,
		attempt.ID,
		positionFloor,
		f.blocks[0].Raw,
		candidate,
	)
	material, err := store.ReadAcceptedMaterial(ctx, f.binding, before.Floor)
	require.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialNotRetained)
	after := observeAcceptedMaterialActiveCandidate(
		t,
		store,
		directory,
		attempt.ID,
		positionFloor,
		f.blocks[0].Raw,
		candidate,
	)
	require.Equal(t, before, after)
}

type acceptedMaterialUnownedCounts struct {
	Attempts       int64
	Active         int64
	Objects        int64
	AttemptRefs    int64
	Retained       int64
	Reservations   int64
	PendingGenesis int64
}

func readAcceptedMaterialUnownedCounts(t *testing.T, store *Store) acceptedMaterialUnownedCounts {
	t.Helper()
	ctx := context.Background()
	var counts acceptedMaterialUnownedCounts
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts").Scan(&counts.Attempts),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM active_publication_attempt").Scan(&counts.Active),
	)
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&counts.Objects))
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs").Scan(&counts.AttemptRefs),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications").Scan(&counts.Retained),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_reservations").Scan(&counts.Reservations),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pending_genesis").Scan(&counts.PendingGenesis),
	)
	return counts
}

type acceptedMaterialActiveCandidateState struct {
	Floor          Floor
	History        HistoryPage
	Attempt        Attempt
	Active         Attempt
	ActivePresent  bool
	AttemptHistory AttemptPage
	Candidate      CandidateMaterial
	Counts         acceptedMaterialUnownedCounts
	File           acceptedMaterialPayloadFileState
	LogicalRows    map[string]string
}

func observeAcceptedMaterialActiveCandidate(
	t *testing.T,
	store *Store,
	directory string,
	attemptID [16]byte,
	expectedFloor Floor,
	expectedFloorRecord []byte,
	expectedCandidate CandidateInput,
) acceptedMaterialActiveCandidateState {
	t.Helper()
	ctx := context.Background()
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, expectedFloor, floor)
	require.Equal(t, uint64(0), floor.Sequence)

	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, history.HasMore)
	require.Len(t, history.Events, 1)
	require.Equal(t, floor, history.Events[0].NewFloor)
	require.Equal(t, "first_use", history.Events[0].Stop)
	var historyRecord []byte
	for _, record := range history.Records {
		if record.Reference.Key == floor.SnapshotKey && bytes.Equal(record.Reference.CID, floor.RecordCID) &&
			record.Reference.Sequence == floor.Sequence {
			historyRecord = bytes.Clone(record.Raw)
		}
	}
	require.NotEmpty(t, historyRecord)
	require.Equal(t, expectedFloorRecord, historyRecord)

	active, activePresent, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	require.True(t, activePresent)
	require.Equal(t, attemptID, active.ID)
	require.Equal(t, AttemptPrepared, active.Lifecycle)
	require.Equal(t, OutcomeNotSubmitted, active.Outcome)
	require.NotNil(t, active.CapturedFloor)
	require.Equal(t, floor, *active.CapturedFloor)
	attempt, err := store.LoadAttempt(ctx, attemptID)
	require.NoError(t, err)
	require.Equal(t, active, attempt)
	attemptHistory, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, attemptHistory.HasMore)
	require.Len(t, attemptHistory.Attempts, 1)
	require.Equal(t, attemptID, attemptHistory.Attempts[0].ID)
	require.Equal(t, AttemptPrepared, attemptHistory.Attempts[0].Lifecycle)
	require.Equal(t, OutcomeNotSubmitted, attemptHistory.Attempts[0].Outcome)

	candidate, err := store.ReadCandidate(ctx, attemptID)
	require.NoError(t, err)
	require.Equal(t, expectedCandidate.SnapshotKey, candidate.SnapshotKey)
	require.Equal(t, expectedCandidate.SnapshotRecord, candidate.SnapshotRecord)
	require.Equal(t, expectedCandidate.HeadRecord, candidate.HeadRecord)
	require.Equal(t, acceptedPayload(expectedCandidate), acceptedPayload(candidate))
	candidateBlob := blobForCandidate(t, expectedCandidate)
	require.Equal(t, candidateBlob, materialBlob(candidate))
	var attemptReference []byte
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT blob_cid FROM attempt_payload_refs WHERE attempt_id=?", attemptID[:]).
			Scan(&attemptReference),
	)
	require.Equal(t, candidateBlob.CID, attemptReference)
	require.Equal(t, testBlobCID(floor), materialBlob(candidate).CID)
	require.Equal(t, testBlobSize(floor), materialBlob(candidate).Size)

	counts := readAcceptedMaterialUnownedCounts(t, store)
	require.Equal(
		t,
		acceptedMaterialUnownedCounts{Attempts: 1, Active: 1, Objects: 1, AttemptRefs: 1, Reservations: 1},
		counts,
	)

	basename, err := payloadBasenameFromCID(testBlobCID(floor))
	require.NoError(t, err)
	require.True(t, validPayloadBasename(basename))
	require.Equal(t, payloadBasename(acceptedPayload(expectedCandidate)), basename)
	require.GreaterOrEqual(t, store.payloadFD, 0)
	var directoryStat unix.Stat_t
	require.NoError(t, unix.Fstat(store.payloadFD, &directoryStat))
	require.Equal(t, uint32(unix.S_IFDIR|0o700), directoryStat.Mode&uint32(unix.S_IFMT|0o777))
	file, err := observeAcceptedMaterialPayloadFile(
		filepath.Join(directory, payloadDirectoryName, basename),
		len(acceptedPayload(expectedCandidate)),
	)
	require.NoError(t, err)
	require.True(t, file.Exists)
	require.Equal(t, acceptedPayload(expectedCandidate), file.Bytes)
	require.Equal(t, uint32(unix.S_IFREG|0o600), file.Mode&uint32(unix.S_IFMT|0o777))
	require.Equal(t, uint32(os.Geteuid()), file.UID)
	require.Equal(t, uint64(1), file.Nlink)

	return acceptedMaterialActiveCandidateState{
		Floor: floor, History: history, Attempt: attempt, Active: active, ActivePresent: activePresent,
		AttemptHistory: attemptHistory, Candidate: candidate, Counts: counts, File: file,
		LogicalRows: readAttemptLogicalRows(t, store),
	}
}

func TestPublicationReadAcceptedMaterialRejectsPositionOnlyFloorBackedByValidOrphan(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	require.Len(t, f.blocks, 1)
	store, directory := newStore(t, f)
	defer store.Close()

	candidate := attemptCandidate(f, 0)
	candidateBlob := blobForCandidate(t, candidate)
	require.NotEmpty(t, acceptedPayload(candidate))
	require.LessOrEqual(t, uint64(len(acceptedPayload(candidate))), publication.MaxBlobBytes)
	require.NoError(t, publication.VerifyPayload(acceptedPayload(candidate), candidateBlob))
	_, err := publication.DecodePayload(acceptedPayload(candidate), candidateBlob)
	require.NoError(t, err)
	basename, err := payloadBasenameFromCID(candidateBlob.CID)
	require.NoError(t, err)
	require.True(t, validPayloadBasename(basename))
	require.Equal(t, payloadBasename(acceptedPayload(candidate)), basename)
	require.NoError(t, assertPayloadDirectoryAbsent(directory))

	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	beforeRows := readAttemptLogicalRows(t, store)
	originalCustodyOps := store.custodyOps
	require.NotNil(t, originalCustodyOps.sync)
	var regularSyncs int
	var injections int
	var probeErr error
	var observations []acceptedMaterialFileSyncObservation
	t.Cleanup(func() { store.custodyOps = originalCustodyOps })
	store.custodyOps.sync = func(fd int) error {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			probeErr = err
			return err
		}
		kind := stat.Mode & unix.S_IFMT
		if kind == unix.S_IFDIR {
			return originalCustodyOps.sync(fd)
		}
		if kind != unix.S_IFREG {
			probeErr = errors.New("unexpected custody sync object")
			return probeErr
		}
		regularSyncs++
		observation := acceptedMaterialFileSyncObservation{
			Device: stat.Dev, Inode: stat.Ino, Mode: stat.Mode,
			Nlink: stat.Nlink, Size: stat.Size,
		}
		if regularSyncs == 2 {
			if store.payloadFD < 0 {
				probeErr = errors.New("payload directory is not pinned")
				return probeErr
			}
			var named unix.Stat_t
			if err := unix.Fstatat(store.payloadFD, basename, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				probeErr = err
				return err
			}
			observation.Named = true
			observation.NamedDevice = named.Dev
			observation.NamedInode = named.Ino
			observation.NamedMode = named.Mode
			observation.NamedNlink = named.Nlink
			observation.NamedSize = named.Size
			observations = append(observations, observation)
			injections++
			return unix.EIO
		}
		observations = append(observations, observation)
		return originalCustodyOps.sync(fd)
	}

	created, createErr := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	store.custodyOps = originalCustodyOps
	require.Equal(t, Attempt{}, created)
	requireErrorMetadata(t, createErr, ErrStorage, StageCustody, ReasonIO)
	require.NoError(t, probeErr)
	require.Equal(t, 2, regularSyncs)
	require.Equal(t, 1, injections)
	require.Len(t, observations, 2)
	secondSync := observations[1]
	require.True(t, secondSync.Named)
	require.Equal(t, secondSync.Device, secondSync.NamedDevice)
	require.Equal(t, secondSync.Inode, secondSync.NamedInode)
	require.Equal(t, uint32(unix.S_IFREG), secondSync.Mode&unix.S_IFMT)
	require.Equal(t, uint32(unix.S_IFREG), secondSync.NamedMode&unix.S_IFMT)
	require.Equal(t, uint64(1), secondSync.Nlink)
	require.Equal(t, uint64(1), secondSync.NamedNlink)
	require.Equal(t, int64(len(acceptedPayload(candidate))), secondSync.Size)
	require.Equal(t, int64(len(acceptedPayload(candidate))), secondSync.NamedSize)

	require.Equal(t, beforeRows, readAttemptLogicalRows(t, store))
	require.Equal(t, acceptedMaterialUnownedCounts{}, readAcceptedMaterialUnownedCounts(t, store))
	payloadDirectory := filepath.Join(directory, payloadDirectoryName)
	require.GreaterOrEqual(t, store.payloadFD, 0)
	var directoryStat unix.Stat_t
	require.NoError(t, unix.Fstat(store.payloadFD, &directoryStat))
	require.Equal(t, uint32(unix.S_IFDIR|0o700), directoryStat.Mode&uint32(unix.S_IFMT|0o777))
	require.Equal(t, []string{basename}, readAcceptedMaterialCapacityDirectoryNames(t, payloadDirectory, 1))
	orphanPath := filepath.Join(payloadDirectory, basename)
	orphan, err := observeAcceptedMaterialPayloadFile(orphanPath, len(acceptedPayload(candidate)))
	require.NoError(t, err)
	require.True(t, orphan.Exists)
	require.Equal(t, acceptedPayload(candidate), orphan.Bytes)
	require.Equal(t, uint32(unix.S_IFREG|0o600), orphan.Mode&uint32(unix.S_IFMT|0o777))
	require.Equal(t, uint32(os.Geteuid()), orphan.UID)
	require.Equal(t, uint64(1), orphan.Nlink)
	require.NoError(t, publication.VerifyPayload(orphan.Bytes, candidateBlob))
	_, err = publication.DecodePayload(orphan.Bytes, candidateBlob)
	require.NoError(t, err)

	observation := f.observation(1)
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
	require.Equal(t, uint64(0), acceptedFloor.Sequence)
	acceptedRecord, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	acceptedRecordCID, err := publication.RecordCID(candidate.SnapshotRecord)
	require.NoError(t, err)
	require.Equal(t, acceptedRecordCID, acceptedFloor.RecordCID)
	require.Equal(t, candidateBlob.CID, testBlobCID(acceptedFloor))
	require.Equal(t, candidateBlob.Size, testBlobSize(acceptedFloor))
	require.Equal(t, candidate.SnapshotKey, acceptedFloor.SnapshotKey)
	require.Equal(t, acceptedRecord.PublicationID, acceptedFloor.PublicationID)
	require.Len(t, observation.Snapshots, 1)
	require.Equal(t, candidate.SnapshotRecord, observation.Snapshots[0].Raw)
	loadedFloor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, acceptedFloor, loadedFloor)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, history.HasMore)
	require.Len(t, history.Events, 1)
	require.Equal(t, acceptedFloor, history.Events[0].NewFloor)
	require.Equal(t, acceptedMaterialUnownedCounts{}, readAcceptedMaterialUnownedCounts(t, store))
	beforeReadRows := readAttemptLogicalRows(t, store)
	beforeReadFile, err := observeAcceptedMaterialPayloadFile(orphanPath, len(acceptedPayload(candidate)))
	require.NoError(t, err)
	require.Equal(t, orphan, beforeReadFile)

	material, err := store.ReadAcceptedMaterial(ctx, f.binding, loadedFloor)
	require.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialNotRetained)
	require.Equal(t, loadedFloor, acceptedFloor)
	require.Equal(t, beforeReadRows, readAttemptLogicalRows(t, store))
	require.Equal(t, acceptedMaterialUnownedCounts{}, readAcceptedMaterialUnownedCounts(t, store))
	afterFloor, afterPresent, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, afterPresent)
	require.Equal(t, loadedFloor, afterFloor)
	afterHistory, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Equal(t, history, afterHistory)
	afterReadFile, err := observeAcceptedMaterialPayloadFile(orphanPath, len(acceptedPayload(candidate)))
	require.NoError(t, err)
	require.Equal(t, orphan, afterReadFile)
}

type acceptedMaterialFileSyncObservation struct {
	Device      uint64
	Inode       uint64
	Mode        uint32
	Nlink       uint64
	Size        int64
	Named       bool
	NamedDevice uint64
	NamedInode  uint64
	NamedMode   uint32
	NamedNlink  uint64
	NamedSize   int64
}

func TestPublicationReadAcceptedMaterialRejectsCorruptAuditBeforeOwnerAndPayloadAccess(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	attempt, finalized := acceptedMaterialRevisionFinalizeGenesis(t, store, f, candidate)
	expectedFloor := cloneFloor(finalized.Floor)
	positive, err := store.ReadAcceptedMaterial(ctx, f.binding, expectedFloor)
	require.NoError(t, err)
	require.Equal(t, expectedFloor, positive.Floor)
	require.Equal(t, candidate.SnapshotRecord, positive.SnapshotRecord)
	require.Equal(t, acceptedPayload(candidate), acceptedPayload(positive))
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	require.Equal(t, -1, reopened.payloadFD)
	healthyPublic := observeAcceptedMaterialAuditPublicState(t, reopened, attempt.ID)
	require.Equal(t, expectedFloor, healthyPublic.Floor)
	healthyRows := readAttemptLogicalRows(t, reopened)
	basename, err := payloadBasenameFromCID(testBlobCID(expectedFloor))
	require.NoError(t, err)
	require.True(t, validPayloadBasename(basename))
	require.Equal(t, payloadBasename(acceptedPayload(candidate)), basename)
	payloadPath := filepath.Join(directory, payloadDirectoryName, basename)
	healthyFile, err := observeAcceptedMaterialPayloadFile(payloadPath, len(acceptedPayload(candidate)))
	require.NoError(t, err)
	require.True(t, healthyFile.Exists)
	require.Equal(t, acceptedPayload(candidate), healthyFile.Bytes)
	require.Equal(t, uint32(unix.S_IFREG|0o600), healthyFile.Mode&uint32(unix.S_IFMT|0o777))
	require.Equal(t, uint32(os.Geteuid()), healthyFile.UID)
	require.Equal(t, uint64(1), healthyFile.Nlink)
	healthyEvent := readAcceptedMaterialAuditEvent(t, reopened, int64(expectedFloor.Revision))
	require.NotEmpty(t, healthyEvent.Body)
	require.NotEqual(t, []byte("{}"), healthyEvent.Body)

	corruptBody := []byte("{}")
	result, err := reopened.db.ExecContext(
		ctx,
		"UPDATE accepted_events SET body=? WHERE revision=?",
		corruptBody,
		int64(expectedFloor.Revision),
	)
	require.NoError(t, err)
	affected, err := result.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)
	faultedEvent := readAcceptedMaterialAuditEvent(t, reopened, int64(expectedFloor.Revision))
	require.Equal(t, corruptBody, faultedEvent.Body)
	require.Equal(t, healthyEvent.Revision, faultedEvent.Revision)
	require.Equal(t, healthyEvent.Mode, faultedEvent.Mode)
	require.Equal(t, healthyEvent.Reason, faultedEvent.Reason)
	require.Equal(t, healthyEvent.Stop, faultedEvent.Stop)
	require.Equal(t, healthyEvent.OldFloor, faultedEvent.OldFloor)
	require.Equal(t, healthyEvent.NewFloor, faultedEvent.NewFloor)
	require.Equal(t, healthyEvent.Digest, faultedEvent.Digest)
	require.Equal(t, healthyEvent.LogicalBytes, faultedEvent.LogicalBytes)
	faultedRows := readAttemptLogicalRows(t, reopened)
	require.NotEqual(t, healthyRows, faultedRows)
	require.Equal(t, -1, reopened.payloadFD)
	faultedFile, err := observeAcceptedMaterialPayloadFile(payloadPath, len(acceptedPayload(candidate)))
	require.NoError(t, err)
	require.Equal(t, healthyFile, faultedFile)

	callerFloor := cloneFloor(expectedFloor)
	material, err := reopened.ReadAcceptedMaterial(ctx, f.binding, expectedFloor)
	require.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrSchema, StageReadAcceptedMaterial, ReasonCorrupt)
	require.Equal(t, expectedFloor, callerFloor)
	require.Equal(t, -1, reopened.payloadFD)
	require.Equal(t, faultedRows, readAttemptLogicalRows(t, reopened))
	require.Equal(t, faultedEvent, readAcceptedMaterialAuditEvent(t, reopened, int64(expectedFloor.Revision)))
	afterFile, err := observeAcceptedMaterialPayloadFile(payloadPath, len(acceptedPayload(candidate)))
	require.NoError(t, err)
	require.Equal(t, faultedFile, afterFile)
}

type acceptedMaterialAuditPublicState struct {
	Floor          Floor
	History        HistoryPage
	Attempt        Attempt
	AttemptHistory AttemptPage
}

func observeAcceptedMaterialAuditPublicState(
	t *testing.T,
	store *Store,
	attemptID [16]byte,
) acceptedMaterialAuditPublicState {
	t.Helper()
	ctx := context.Background()
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, history.HasMore)
	require.Len(t, history.Events, 1)
	attempt, err := store.LoadAttempt(ctx, attemptID)
	require.NoError(t, err)
	require.Equal(t, AttemptRetiredSuccess, attempt.Lifecycle)
	require.Equal(t, OutcomeCurrent, attempt.Outcome)
	attemptHistory, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, attemptHistory.HasMore)
	require.Len(t, attemptHistory.Attempts, 1)
	require.Equal(t, attemptID, attemptHistory.Attempts[0].ID)
	require.Equal(t, AttemptRetiredSuccess, attemptHistory.Attempts[0].Lifecycle)
	return acceptedMaterialAuditPublicState{
		Floor:          floor,
		History:        history,
		Attempt:        attempt,
		AttemptHistory: attemptHistory,
	}
}

type acceptedMaterialAuditEvent struct {
	Revision     int64
	Mode         string
	Reason       string
	Stop         string
	OldFloor     []byte
	NewFloor     []byte
	Body         []byte
	Digest       []byte
	LogicalBytes int64
}

func readAcceptedMaterialAuditEvent(t *testing.T, store *Store, revision int64) acceptedMaterialAuditEvent {
	t.Helper()
	var event acceptedMaterialAuditEvent
	err := store.db.QueryRowContext(context.Background(), "SELECT revision,mode,reason,stop,old_floor,new_floor,body,digest,logical_bytes FROM accepted_events WHERE revision=?", revision).
		Scan(
			&event.Revision, &event.Mode, &event.Reason, &event.Stop, &event.OldFloor, &event.NewFloor, &event.Body, &event.Digest, &event.LogicalBytes,
		)
	require.NoError(t, err)
	event.OldFloor = bytes.Clone(event.OldFloor)
	event.NewFloor = bytes.Clone(event.NewFloor)
	event.Body = bytes.Clone(event.Body)
	event.Digest = bytes.Clone(event.Digest)
	return event
}

const testDID = "did:plc:abcdefghijklmnopqrstuvwx"

type fixture struct {
	t              testing.TB
	binding        Binding
	payload        []byte
	blocks         []SnapshotBlock
	recordMIMEType string
}

func newFixture(t *testing.T, backend Backend) fixture {
	t.Helper()
	payloadSnapshot := model.Snapshot{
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
					Content: []byte("synthetic publication state payload"),
					Mode:    0o600,
				},
			},
		},
	}
	blob, err := packed.Pack(payloadSnapshot)
	require.NoError(t, err)
	repository := "at://" + testDID
	if backend == BackendSpaces {
		repository += "/systems.lamb.dottie.vaultSnapshotV2/record"
	}
	binding := Binding{AccountDID: testDID, Backend: backend, Repository: repository}
	binding.Vault[0] = 9
	return fixture{
		t:              t,
		binding:        binding,
		payload:        bytes.Clone(blob.Payload),
		recordMIMEType: publication.SnapshotBlobMIMEType,
	}
}

func (f *fixture) appendRecord(t *testing.T, sequence uint64) SnapshotBlock {
	t.Helper()
	require.Equal(t, uint64(len(f.blocks)), sequence)
	var parent []byte
	if sequence > 0 {
		var err error
		parent, err = publication.RecordCID(f.blocks[sequence-1].Raw)
		require.NoError(t, err)
	}
	blobCID, err := publication.RawPayloadCID(f.payload)
	require.NoError(t, err)
	record := publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          f.binding.Vault,
		PublicationSeq: sequence,
		Parent:         parent,
		Segments: []publication.SnapshotSegment{{
			Target: fixturePackedTarget(),
			Form:   publication.SegmentFormPacked,
			Blob: publication.BlobReference{
				CID:      blobCID,
				Size:     uint64(len(f.payload)),
				MIMEType: f.recordMIMEType,
			},
		}},
	}
	binary.BigEndian.PutUint64(record.PublicationID[8:], sequence+1)
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	key, err := publication.SequenceKey(sequence)
	require.NoError(t, err)
	block := SnapshotBlock{Key: key, Raw: raw}
	f.blocks = append(f.blocks, block)
	return block
}

func (f *fixture) observation(count int) Observation {
	f.t.Helper()
	require.Positive(f.t, count)
	require.GreaterOrEqual(f.t, len(f.blocks), count)
	blocks := make([]SnapshotBlock, count)
	for i := range blocks {
		blocks[i] = SnapshotBlock{Key: f.blocks[i].Key, Raw: bytes.Clone(f.blocks[i].Raw)}
	}
	candidate := blocks[len(blocks)-1]
	cid, err := publication.RecordCID(candidate.Raw)
	require.NoError(f.t, err)
	record, err := publication.DecodeSnapshot(candidate.Raw)
	require.NoError(f.t, err)
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          f.binding.Vault,
			PublicationSeq: record.PublicationSeq,
			SnapshotCID:    cid,
		},
	)
	require.NoError(f.t, err)
	context := SuppliedContext{RepositoryRevision: "revision-1", RepositoryDigest: []byte{1, 2, 3}}
	if f.binding.Backend == BackendSpaces {
		context.Policy = &Policy{Revision: "policy-1", Identity: []byte{4, 5, 6}, OwnerOnly: true}
	}
	return Observation{Origin: f.binding, SuppliedContext: context, Head: head, Snapshots: blocks}
}

func newStore(t *testing.T, f fixture, limits ...Limits) (*Store, string) {
	t.Helper()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	require.NoError(t, validateBinding(f.binding))
	require.NoError(t, validateLimits(DefaultLimits()))
	require.NoError(t, checkPrivateDirectory(directory))
	var store *Store
	var err error
	if len(limits) == 0 {
		store, err = Open(directory, f.binding)
	} else {
		store, err = OpenWithLimits(directory, f.binding, limits[0])
	}
	require.NoError(t, err)
	return store, directory
}

func assertFloorMatchesFixture(t *testing.T, floor Floor, observation Observation, block SnapshotBlock) {
	t.Helper()
	record, err := publication.DecodeSnapshot(block.Raw)
	require.NoError(t, err)
	cid, err := publication.RecordCID(block.Raw)
	require.NoError(t, err)
	assert.Equal(t, observation.Origin, floor.Binding)
	assert.Equal(t, observation.SuppliedContext, floor.SuppliedContext)
	assert.Equal(t, observation.Head, floor.Head)
	assert.Equal(t, block.Key, floor.SnapshotKey)
	assert.Equal(t, record.PublicationSeq, floor.Sequence)
	assert.Equal(t, record.PublicationID, floor.PublicationID)
	assert.Equal(t, cid, floor.RecordCID)
	assert.Equal(t, testBlob(record).CID, testBlobCID(floor))
	assert.Equal(t, testBlob(record).Size, testBlobSize(floor))
}

func prepareFirstUse(t *testing.T, store *Store, observation Observation, payload []byte) Proposal {
	t.Helper()
	proposal, err := store.Prepare(context.Background(), ModeFirstUse, observation, payload)
	require.NoError(t, err)
	return proposal
}

func TestStoreFirstUseAdvanceHistoryAndPayloadAvailability(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	observation := f.observation(1)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	before, exists, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, exists)
	assert.Equal(t, Floor{}, before)
	accepted, err := store.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), accepted.Revision)
	assert.Equal(t, uint64(1), accepted.Generation)
	floor, exists, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, exists)
	assert.Equal(t, accepted, floor)
	changedContext := observation
	changedContext.SuppliedContext.RepositoryRevision = "same-position-new-context"
	noOpProposal, err := store.Prepare(ctx, ModeAdvance, changedContext, f.payload)
	require.NoError(t, err)
	noOpFloor, err := store.Accept(ctx, ModeAdvance, noOpProposal.StateToken, changedContext, f.payload, [32]byte{})
	require.NoError(t, err)
	assert.Equal(t, accepted, noOpFloor)
	assert.Equal(t, observation.SuppliedContext, noOpFloor.SuppliedContext)
	page, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	assert.Equal(t, "first_use", page.Events[0].Stop)
	require.Len(t, page.Records, 1)
	cid, err := publication.RecordCID(page.Records[0].Raw)
	require.NoError(t, err)
	assert.Equal(t, cid, page.Events[0].Trace[0].CID)
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	loaded, exists, err := reopened.Load(ctx)
	require.NoError(t, err)
	assert.True(t, exists)
	assert.Equal(t, accepted, loaded)
	_, err = reopened.Prepare(ctx, ModeAdvance, observation, nil)
	require.Error(t, err, "decoded marker must not substitute for the payload bytes")
	noOp, err := reopened.Prepare(ctx, ModeAdvance, observation, f.payload)
	require.NoError(t, err)
	missingPayload, err := reopened.Accept(ctx, ModeAdvance, noOp.StateToken, observation, nil, [32]byte{})
	require.Error(t, err)
	assert.Equal(t, Floor{}, missingPayload)
	result, err := reopened.Accept(ctx, ModeAdvance, noOp.StateToken, observation, f.payload, [32]byte{})
	require.NoError(t, err)
	assert.Equal(t, accepted, result)
	assert.Equal(t, uint64(1), result.Revision)
}

func TestStoreMultiLinkAdvanceAndReplacementHistory(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	for sequence := range uint64(4) {
		f.appendRecord(t, sequence)
	}
	store, directory := newStore(t, f)
	firstObs := f.observation(1)
	first := prepareFirstUse(t, store, firstObs, f.payload)
	floor, err := store.Accept(ctx, ModeFirstUse, first.StateToken, firstObs, f.payload, first.Confirmation)
	require.NoError(t, err)
	initialFloor := cloneFloor(floor)
	advanceObs := f.observation(4)
	advance, err := store.Prepare(ctx, ModeAdvance, advanceObs, f.payload)
	require.NoError(t, err)
	assert.Equal(t, "joined", advance.Stop)
	assert.Len(t, advance.Trace, 3)
	floor, err = store.Accept(ctx, ModeAdvance, advance.StateToken, advanceObs, f.payload, [32]byte{})
	require.NoError(t, err)
	assert.Equal(t, uint64(2), floor.Revision)
	assert.Equal(t, uint64(1), floor.Generation)
	advancedFloor := cloneFloor(floor)

	f.appendRecord(t, 4)
	f.appendRecord(t, 5)
	replacementObs := f.observation(6)
	replacementObs.Snapshots = []SnapshotBlock{{Key: f.blocks[5].Key, Raw: bytes.Clone(f.blocks[5].Raw)}}
	replacement, err := store.Prepare(ctx, ModeReplaceFloor, replacementObs, f.payload)
	require.NoError(t, err)
	assert.Equal(t, ReasonMissingLineage, replacement.Reason)
	assert.Equal(
		t,
		"replace floor: loses continuity with the prior recorded publication; no apply",
		replacement.Warning,
	)
	oldDBID := floor.DatabaseID
	floor, err = store.Accept(
		ctx,
		ModeReplaceFloor,
		replacement.StateToken,
		replacementObs,
		f.payload,
		replacement.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), floor.Generation)
	assert.Equal(t, ProvenanceReplace, floor.Provenance)
	assert.Equal(t, oldDBID, floor.DatabaseID)
	replacedFloor := cloneFloor(floor)
	rollbackObs := f.observation(1)
	rollbackObs.SuppliedContext.RepositoryRevision = "rollback-revision"
	rollbackProposal, err := store.Prepare(ctx, ModeReplaceFloor, rollbackObs, f.payload)
	require.NoError(t, err)
	assert.Equal(t, ReasonRollback, rollbackProposal.Reason)
	floor, err = store.Accept(
		ctx,
		ModeReplaceFloor,
		rollbackProposal.StateToken,
		rollbackObs,
		f.payload,
		rollbackProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(3), floor.Generation)
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	page, err := reopened.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, page.Events, 4)
	assert.Equal(
		t,
		[]uint64{1, 2, 3, 4},
		[]uint64{page.Events[0].Revision, page.Events[1].Revision, page.Events[2].Revision, page.Events[3].Revision},
	)
	assert.Equal(
		t,
		[]string{"first_use", "joined", "missing_parent", "rollback"},
		[]string{page.Events[0].Stop, page.Events[1].Stop, page.Events[2].Stop, page.Events[3].Stop},
	)
	assert.Equal(t, firstObs.SuppliedContext, page.Events[0].NewFloor.SuppliedContext)
	assert.Equal(t, advanceObs.SuppliedContext, page.Events[1].NewFloor.SuppliedContext)
	assert.Equal(t, replacementObs.SuppliedContext, page.Events[2].NewFloor.SuppliedContext)
	assert.Equal(t, rollbackObs.SuppliedContext, page.Events[3].NewFloor.SuppliedContext)
	assertFloorMatchesFixture(t, page.Events[0].NewFloor, firstObs, f.blocks[0])
	assertFloorMatchesFixture(t, page.Events[1].NewFloor, advanceObs, f.blocks[3])
	assertFloorMatchesFixture(t, page.Events[2].NewFloor, replacementObs, f.blocks[5])
	assertFloorMatchesFixture(t, page.Events[3].NewFloor, rollbackObs, f.blocks[0])
	require.NotNil(t, page.Events[1].OldFloor)
	require.NotNil(t, page.Events[2].OldFloor)
	require.NotNil(t, page.Events[3].OldFloor)
	assert.Equal(t, initialFloor, *page.Events[1].OldFloor)
	assert.Equal(t, advancedFloor, *page.Events[2].OldFloor)
	assert.Equal(t, replacedFloor, *page.Events[3].OldFloor)
	assertFloorMatchesFixture(t, *page.Events[1].OldFloor, firstObs, f.blocks[0])
	assertFloorMatchesFixture(t, *page.Events[2].OldFloor, advanceObs, f.blocks[3])
	assertFloorMatchesFixture(t, *page.Events[3].OldFloor, replacementObs, f.blocks[5])
	seenZero := 0
	for _, record := range page.Records {
		if bytes.Equal(record.Reference.CID, initialFloor.RecordCID) {
			seenZero++
			assert.Equal(t, f.blocks[0].Raw, record.Raw)
		}
	}
	assert.Equal(t, 1, seenZero)
	for _, event := range page.Events {
		for index, ref := range event.Trace {
			var matched bool
			for _, record := range page.Records {
				if bytes.Equal(ref.CID, record.Reference.CID) {
					matched = true
					computed, err := publication.RecordCID(record.Raw)
					require.NoError(t, err)
					assert.Equal(t, computed, ref.CID)
					break
				}
			}
			require.True(t, matched)
			if index+1 < len(event.Trace) {
				var current, previous []byte
				for _, record := range page.Records {
					if bytes.Equal(record.Reference.CID, ref.CID) {
						current = record.Raw
					}
					if bytes.Equal(record.Reference.CID, event.Trace[index+1].CID) {
						previous = record.Raw
					}
				}
				require.NoError(t, publication.VerifySuccessor(previous, current, ref.Key))
			}
		}
		if event.Stop == "joined" {
			var held, oldest []byte
			for _, record := range page.Records {
				if bytes.Equal(record.Reference.CID, event.OldFloor.RecordCID) {
					held = record.Raw
				}
			}
			last := event.Trace[len(event.Trace)-1]
			for _, record := range page.Records {
				if bytes.Equal(record.Reference.CID, last.CID) {
					oldest = record.Raw
				}
			}
			require.NoError(t, publication.VerifySuccessor(held, oldest, last.Key))
		}
	}
	firstPage, err := reopened.History(ctx, 0, 2)
	require.NoError(t, err)
	assert.True(t, firstPage.HasMore)
	assert.Equal(t, uint64(2), firstPage.NextRevision)
	secondPage, err := reopened.History(ctx, firstPage.NextRevision, 2)
	require.NoError(t, err)
	assert.False(t, secondPage.HasMore)
	require.Len(t, secondPage.Events, 2)
}

func TestStoreOriginUTF8AndStaleTokensRefuseWithoutWrites(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendSpaces)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	observation := f.observation(1)
	wrong := observation
	wrong.Origin.AccountDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	wrong.Origin.Repository = "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/systems.lamb.dottie.vaultSnapshotV2/record"
	wrongID, err := store.RecordObservation(ctx, wrong)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Equal(t, [32]byte{}, wrongID)
	assert.Equal(t, "binding", bindingReason(err))
	wrongBackend := observation
	wrongBackend.Origin.Backend = BackendPublicRepo
	wrongBackend.Origin.Repository = "at://" + testDID
	_, err = store.RecordObservation(ctx, wrongBackend)
	require.ErrorIs(t, err, ErrInvalid)
	var cached int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM cache_observations").Scan(&cached))
	assert.Equal(t, 0, cached)
	invalid := observation
	invalid.SuppliedContext.Policy = &Policy{Revision: string([]byte{0x80}), Identity: []byte{1}, OwnerOnly: true}
	_, err = store.Prepare(ctx, ModeFirstUse, invalid, f.payload)
	require.ErrorIs(t, err, ErrInvalid)
	invalid.SuppliedContext.Policy.Revision = string([]byte{0x81})
	_, err = store.Prepare(ctx, ModeFirstUse, invalid, f.payload)
	require.ErrorIs(t, err, ErrInvalid)
	invalid = observation
	invalid.SuppliedContext.RepositoryRevision = string([]byte{0x80})
	_, err = store.Prepare(ctx, ModeFirstUse, invalid, f.payload)
	require.ErrorIs(t, err, ErrInvalid)
	invalid.SuppliedContext.RepositoryRevision = string([]byte{0x81})
	_, err = store.RecordObservation(ctx, invalid)
	require.ErrorIs(t, err, ErrInvalid)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	competing := prepareFirstUse(t, store, observation, f.payload)
	changedContext := observation
	changedContext.SuppliedContext.RepositoryRevision = "changed-revision"
	_, err = store.Accept(ctx, ModeFirstUse, proposal.StateToken, changedContext, f.payload, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonConfirmation)
	_, err = store.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, competing.StateToken, observation, f.payload, competing.Confirmation)
	requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonStale)
	_, exists, err := store.Load(ctx)
	require.NoError(t, err)
	assert.True(t, exists)
}

func TestStoreSeparateCacheAndAcceptedBudgetsAndDatabaseIdentity(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	for sequence := range uint64(3) {
		f.appendRecord(t, sequence)
	}
	limits := DefaultLimits()
	limits.CacheObservationCount = 1
	limits.CacheRecordCount = 1
	limits.CacheLogicalBytes = 1 << 20
	store, directory := newStore(t, f, limits)
	first := f.observation(1)
	firstID, err := store.RecordObservation(ctx, first)
	require.NoError(t, err)
	repeatedID, err := store.RecordObservation(ctx, first)
	require.NoError(t, err)
	assert.Equal(t, firstID, repeatedID)
	second := f.observation(2)
	_, err = store.RecordObservation(ctx, second)
	require.ErrorIs(t, err, ErrLimit)
	proposal := prepareFirstUse(t, store, first, f.payload)
	firstFloor, err := store.Accept(ctx, ModeFirstUse, proposal.StateToken, first, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	advance, err := store.Prepare(ctx, ModeAdvance, second, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeAdvance, advance.StateToken, second, f.payload, [32]byte{})
	require.NoError(t, err)
	replacement, err := store.Prepare(ctx, ModeReplaceFloor, first, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeReplaceFloor, replacement.StateToken, first, f.payload, replacement.Confirmation)
	require.NoError(t, err)
	oldFloor, exists, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, exists)
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonLimits)
	assert.Nil(t, reopened)
	wrongBinding := f.binding
	wrongBinding.Backend = BackendSpaces
	wrongBinding.Repository = "at://" + testDID + "/systems.lamb.dottie.vaultSnapshotV2/record"
	_, err = OpenWithLimits(directory, wrongBinding, limits)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	otherDir := t.TempDir()
	require.NoError(t, os.Chmod(otherDir, 0o700))
	other, err := Open(otherDir, f.binding)
	require.NoError(t, err)
	defer other.Close()
	otherProposal, err := other.Prepare(ctx, ModeFirstUse, first, f.payload)
	require.NoError(t, err)
	fresh, err := other.Accept(
		ctx,
		ModeFirstUse,
		otherProposal.StateToken,
		first,
		f.payload,
		otherProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, firstFloor.Sequence, fresh.Sequence)
	assert.Equal(t, firstFloor.Generation, fresh.Generation)
	assert.NotEqual(t, firstFloor.DatabaseID, fresh.DatabaseID)
	assert.NotEqual(t, oldFloor.DatabaseID, other.databaseID)
}

func TestStoreOpenRejectsUnsafeExistingModesWithoutRepair(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	path := filepath.Join(directory, "publication.db.lock")
	require.NoError(t, os.WriteFile(path, []byte("lock"), 0o644))
	require.NoError(t, os.Chmod(path, 0o644))
	_, err := Open(directory, f.binding)
	require.ErrorIs(t, err, ErrInvalid)
	info, statErr := os.Stat(path)
	require.NoError(t, statErr)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

func TestCanonicalJSONEncodingUsesBase64AndDoesNotEscapeHTML(t *testing.T) {
	var dbid [32]byte
	for index := range dbid {
		dbid[index] = byte(index)
	}
	wire := stateTokenWire{
		Version:    1,
		DatabaseID: bytes.Clone(dbid[:]),
		Revision:   7,
		Generation: 2,
		Binding: bindingToWire(
			Binding{AccountDID: "<>&", Backend: BackendPublicRepo, Repository: "at://did:plc:abcdefghijklmnopqrstuvwx"},
		),
		Limits: limitsToWire(DefaultLimits()),
		Floor:  nil,
	}
	encoded, err := canonicalJSON(wire)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "\\u003c")
	assert.Contains(t, string(encoded), "\"databaseId\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"")
	var decoded stateTokenWire
	require.NoError(t, strictJSON(encoded, &decoded))
	assert.Equal(t, encoded, mustCanonicalJSON(t, decoded))
	var unknown map[string]any
	require.NoError(t, json.Unmarshal(encoded, &unknown))
	unknown["extension"] = true
	bad, err := json.Marshal(unknown)
	require.NoError(t, err)
	assert.Error(t, strictJSON(bad, &decoded))
}

func mustCanonicalJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := canonicalJSON(value)
	require.NoError(t, err)
	return encoded
}
func bindingReason(err error) string {
	if closed, ok := errors.AsType[*closedError](err); ok {
		return string(closed.Reason())
	}
	return ""
}

func fixturePackedTarget() model.Target {
	return model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
}

func TestOpenRejectsSQLitePrefixLookalikeAsForeignSchema(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	path := filepath.Join(dir, "publication.db")
	db, err := sql.Open("sqlite", dbDSN(path, false))
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE sqliteX(value TEXT NOT NULL)")
	require.NoError(t, err)
	_, err = db.Exec("INSERT INTO sqliteX(value) VALUES('preserve')")
	require.NoError(t, err)
	var mode string
	require.NoError(t, db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode))
	require.NoError(t, db.Close())
	require.NoError(t, os.Chmod(path, 0o600))
	_, err = Open(dir, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonSchema)
	check, err := sql.Open("sqlite", dbDSN(path, false))
	require.NoError(t, err)
	var value string
	require.NoError(t, check.QueryRow("SELECT value FROM sqliteX").Scan(&value))
	assert.Equal(t, "preserve", value)
	require.NoError(t, check.QueryRow("PRAGMA journal_mode").Scan(&mode))
	assert.Equal(t, "delete", mode)
	require.NoError(t, check.Close())
}

func TestOpenRejectsLookalikeObjectInRecognizedSchema(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, dir := newStore(t, f)
	_, err := store.db.ExecContext(context.Background(), "CREATE TABLE SQLiteX(value TEXT)")
	require.NoError(t, err)
	require.NoError(t, store.Close())
	_, err = Open(dir, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonSchema)
}

func TestOpenRefusesSyntheticV1SchemaWithoutAdoption(t *testing.T) {
	base := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(base, "home"),
		ConfigHome: filepath.Join(base, "config"),
		StateHome:  filepath.Join(base, "state"),
		CacheHome:  filepath.Join(base, "cache"),
		DataHome:   filepath.Join(base, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	v1, err := v1state.Open(paths)
	require.NoError(t, err)
	version, err := v1.SchemaVersion()
	require.NoError(t, err)
	assert.Equal(t, v1state.LatestSchemaVersion, version)
	statePath := filepath.Join(paths.AppStateDir(), "state.db")
	require.NoError(t, v1.Close())
	v1Bytes, err := os.ReadFile(statePath)
	require.NoError(t, err)
	require.NotEmpty(t, v1Bytes)

	f := newFixture(t, BackendPublicRepo)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	publicationPath := filepath.Join(dir, "publication.db")
	require.NoError(t, os.WriteFile(publicationPath, v1Bytes, 0o600))
	require.NoError(t, os.Chmod(publicationPath, 0o600))
	_, err = Open(dir, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonSchema)
	check, err := sql.Open("sqlite", dbDSN(publicationPath, true))
	require.NoError(t, err)
	var copiedVersion int
	require.NoError(t, check.QueryRow("SELECT version FROM schema_version WHERE singleton=1").Scan(&copiedVersion))
	assert.Equal(t, v1state.LatestSchemaVersion, copiedVersion)
	require.NoError(t, check.Close())
}

func TestOpenRefusesNewerSyntheticSchema(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	path := filepath.Join(dir, "publication.db")
	db, err := sql.Open("sqlite", dbDSN(path, false))
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE future_state(value TEXT)")
	require.NoError(t, err)
	_, err = db.Exec("PRAGMA application_id=1146376242")
	require.NoError(t, err)
	_, err = db.Exec("PRAGMA user_version=2")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	require.NoError(t, os.Chmod(path, 0o600))
	_, err = Open(dir, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonSchema)
}

func TestOpenRejectsWrongBindingBeforeReadWriteOpen(t *testing.T) {
	f := newFixture(t, BackendSpaces)
	store, dir := newStore(t, f)
	require.NoError(t, store.Close())
	wrong := f.binding
	wrong.Repository = "at://" + testDID + "/systems.lamb.dottie.vaultSnapshotV2/other-record"
	var points []int
	options := DefaultOpenOptions()
	options.openFault = func(point int, _ *sqliteFile) error {
		points = append(points, point)
		return nil
	}
	_, err := OpenWithOptions(dir, wrong, options)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	assert.Equal(t, []int{openRootAcquiredFault, openLockAcquiredFault}, points)

	reopened, err := Open(dir, f.binding)
	require.NoError(t, err)
	require.NoError(t, reopened.Close())
}

func TestOpenSQLiteFileRepeatsPreflightBeforeCreateOrPrepare(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	walPath := filepath.Join(dir, storeWalName)
	prepared := false
	_, err := openSQLiteFile(dir, sqliteFileConfig{
		LockName:     storeLockName,
		DatabaseName: storeDatabaseName,
		Preflight:    preflightStoreFiles,
		Prepare: func(string) (sqliteFileInitializer, error) {
			prepared = true
			return nil, os.ErrInvalid
		},
	}, &sqliteFileHooks{Fault: func(point int, _ *sqliteFile) error {
		if point == openLockAcquiredFault {
			require.NoError(t, os.Symlink("missing", walPath))
		}
		return nil
	}})
	require.ErrorIs(t, err, errSQLiteOpenUnsafePath)
	assert.False(t, prepared)
	_, err = os.Lstat(filepath.Join(dir, storeDatabaseName))
	require.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, os.Remove(walPath))
	f := newFixture(t, BackendPublicRepo)
	store, err := Open(dir, f.binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func TestOpenWithOptionsUnwindsConnectionFaultWithoutExposingCause(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	cause := fmt.Errorf("open-hook-canary: %w", context.Canceled)
	options := DefaultOpenOptions()
	var acquired *sqliteFile
	options.openFault = func(point int, file *sqliteFile) error {
		if point == openConnectionAcquiredFault {
			acquired = file
			return cause
		}
		return nil
	}
	store, err := OpenWithOptions(dir, f.binding, options)
	requireErrorMetadata(t, err, ErrStorage, StageOpen, ReasonCanceled)
	assert.Nil(t, store)
	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, cause)
	assert.NotContains(t, err.Error(), "open-hook-canary")

	require.NotNil(t, acquired)
	var stat syscall.Stat_t
	require.ErrorIs(t, syscall.Fstat(acquired.RootFD(), &stat), syscall.EBADF)
	require.ErrorIs(t, acquired.TestConn().PingContext(t.Context()), sql.ErrConnDone)
	require.ErrorContains(t, acquired.DB().PingContext(t.Context()), "database is closed")
	assert.FileExists(t, filepath.Join(dir, storeDatabaseName))

	store, err = Open(dir, f.binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func TestOpenRejectsSymlinkFIFOAndHardlinkWithoutRepair(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o700))
		target := filepath.Join(dir, "target")
		require.NoError(t, os.WriteFile(target, []byte("safe-target"), 0o600))
		path := filepath.Join(dir, "publication.db")
		require.NoError(t, os.Symlink(target, path))
		_, err := Open(dir, f.binding)
		requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
		data, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, []byte("safe-target"), data)
		info, err := os.Stat(target)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})
	t.Run("fifo", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o700))
		require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "publication.db"), 0o600))
		_, err := Open(dir, f.binding)
		requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	})
	t.Run("hardlink", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o700))
		target := filepath.Join(dir, "target")
		require.NoError(t, os.WriteFile(target, []byte("hardlink-target"), 0o600))
		path := filepath.Join(dir, "publication.db")
		require.NoError(t, os.Link(target, path))
		_, err := Open(dir, f.binding)
		requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
		data, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, []byte("hardlink-target"), data)
	})
}
