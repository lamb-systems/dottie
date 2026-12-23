package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
)

func TestPublicationAttemptCommitSucceededButReturnedErrorRequiresReadback(t *testing.T) {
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
	store.commitTransaction = func(tx *sql.Tx) error {
		if err := tx.Commit(); err != nil {
			return err
		}
		return errors.New("commit canary")
	}
	result, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageAttempt, ReasonCommitUnknown)
	assert.Equal(t, Attempt{}, result)
	assert.True(t, store.needsReadback)
	_, err = store.PrepareDispatch(ctx, proposal.AttemptID, DispatchUpload, view, review)
	requireErrorMetadata(t, err, ErrStorage, StageDispatch, ReasonCommitUnknown)
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Floor{}, floor)
	assert.False(t, store.needsReadback)
	active, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, proposal.AttemptID, active.ID)
	store.commitTransaction = func(tx *sql.Tx) error { return tx.Commit() }
	dispatch, err := store.PrepareDispatch(ctx, active.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	upload, err := store.BeginUpload(ctx, active.ID, dispatch.StateToken, view, review, dispatch.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(upload))
}

func TestPublicationAttemptDeferredCommitErrorRollsBackAndAllowsSubsequentWrite(t *testing.T) {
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
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	dispatch, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	for _, statement := range []string{
		"CREATE TEMP TABLE attempt_commit_parent(id INTEGER PRIMARY KEY)",
		"CREATE TEMP TABLE attempt_commit_child(id INTEGER REFERENCES attempt_commit_parent(id) DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TEMP TRIGGER attempt_commit_failure AFTER UPDATE ON main.publication_attempts BEGIN INSERT INTO attempt_commit_child(id) VALUES(NEW.mutation_revision); END",
	} {
		_, err := store.db.ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	material, err := store.BeginUpload(ctx, attempt.ID, dispatch.StateToken, view, review, dispatch.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageDispatch, ReasonCommitUnknown)
	assert.Equal(t, UploadMaterial{}, material)
	assert.True(t, store.needsReadback)
	loadedFloor, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Floor{}, loadedFloor)
	assert.False(t, store.needsReadback)
	attemptAfter, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptPrepared, attemptAfter.Lifecycle)
	for _, statement := range []string{"DROP TRIGGER attempt_commit_failure", "DROP TABLE attempt_commit_child", "DROP TABLE attempt_commit_parent"} {
		_, err := store.db.ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	freshDispatch, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	material, err = store.BeginUpload(
		ctx,
		attempt.ID,
		freshDispatch.StateToken,
		view,
		review,
		freshDispatch.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(material))
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	attemptAfter, err = reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, attemptAfter.Lifecycle)
}

func TestPublicationAttemptSubmissionCommitUnknownNeverReturnsBatchOrRetry(t *testing.T) {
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
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, uploadProposal.StateToken, view, review, uploadProposal.Confirmation)
	require.NoError(t, err)
	submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	store.commitTransaction = commitThenReturnError
	material, err := store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		view,
		review,
		submissionProposal.Confirmation,
	)
	requireErrorMetadata(t, err, ErrStorage, StageDispatch, ReasonCommitUnknown)
	assert.Equal(t, SubmissionMaterial{}, material)
	loadedFloor, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Floor{}, loadedFloor)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptMayHaveSubmitted, loaded.Lifecycle)
	_, err = store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonTransition)
}

func TestPublicationAttemptFinalizeCommitUnknownRequiresCompleteReadback(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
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
	store.commitTransaction = commitThenReturnError
	finalized, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	requireErrorMetadata(t, err, ErrStorage, StageFinalize, ReasonCommitUnknown)
	assert.Equal(t, Finalization{}, finalized)
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, uint64(0), floor.Sequence)
	retired, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredSuccess, retired.Lifecycle)
	var retained int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications").Scan(&retained))
	assert.Equal(t, 1, retained)
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	floor, present, err = reopened.Load(ctx)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, uint64(0), floor.Sequence)
}

func TestPublicationAttemptAbandonCommitUnknownRequiresCompleteReadback(t *testing.T) {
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
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	abandon, err := store.PrepareAbandon(ctx, attempt.ID, nil)
	require.NoError(t, err)
	store.commitTransaction = commitThenReturnError
	retired, err := store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, nil, abandon.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageAbandon, ReasonCommitUnknown)
	assert.Equal(t, Attempt{}, retired)
	_, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	retired, err = store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
	var refs int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs").Scan(&refs))
	assert.Equal(t, 0, refs)
}

func TestPublicationAttemptAdmissionCommitRollbackAllowsRealRetryAfterReadback(t *testing.T) {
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
	before := readAttemptLogicalRows(t, store)
	sentinel := filepath.Join(directory, "commit-sentinel")
	sentinelBytes := []byte("unchanged admission commit sentinel")
	require.NoError(t, os.WriteFile(sentinel, sentinelBytes, 0o600))
	installDeferredAttemptCommitFailure(
		t,
		store,
		"CREATE TEMP TRIGGER fail_admission_commit AFTER INSERT ON main.publication_attempts BEGIN INSERT INTO attempt_commit_child(id) VALUES(101); END",
	)
	result, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageAttempt, ReasonCommitUnknown)
	assert.Equal(t, Attempt{}, result)
	assert.True(t, store.needsReadback)
	payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
	orphan, err := os.ReadFile(payloadPath)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), orphan)
	_, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.False(t, store.needsReadback)
	assert.Equal(t, before, readAttemptLogicalRows(t, store))
	var attempts, objects, refs int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts").Scan(&attempts))
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&objects))
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs").Scan(&refs))
	assert.Zero(t, attempts)
	assert.Zero(t, objects)
	assert.Zero(t, refs)
	sentinelAfter, err := os.ReadFile(sentinel)
	require.NoError(t, err)
	assert.Equal(t, sentinelBytes, sentinelAfter)
	removeDeferredAttemptCommitFailure(t, store, "fail_admission_commit")
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	_, present, err = reopened.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, before, readAttemptLogicalRows(t, reopened))
	attempt, err := reopened.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, proposal.AttemptID, attempt.ID)
	assert.Equal(t, AttemptPrepared, attempt.Lifecycle)
}

func TestPublicationAttemptSubmissionCommitRollbackAllowsFreshBoundaryAfterReadback(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitPreparationForFaultTest(t, store, candidate, empty, review)
	before := readAttemptLogicalRows(t, store)
	candidateBefore, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	proposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, empty, review)
	require.NoError(t, err)
	installDeferredAttemptCommitFailure(
		t,
		store,
		"CREATE TEMP TRIGGER fail_submission_commit AFTER INSERT ON main.attempt_events WHEN NEW.kind='may-have-submitted' BEGIN INSERT INTO attempt_commit_child(id) VALUES(102); END",
	)
	material, err := store.BeginSubmission(ctx, attempt.ID, proposal.StateToken, empty, review, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageDispatch, ReasonCommitUnknown)
	assert.Equal(t, SubmissionMaterial{}, material)
	assert.True(t, store.needsReadback)
	_, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.False(t, store.needsReadback)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, loaded.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, loaded.Outcome)
	assert.Equal(t, before, readAttemptLogicalRows(t, store))
	candidateAfter, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, candidateBefore, candidateAfter)
	removeDeferredAttemptCommitFailure(t, store, "fail_submission_commit")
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
}

func TestPublicationAttemptFinalizeCommitRollbackAllowsRealRetryAfterReadback(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	current := attemptView(f, f.observation(1), false)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	before := readAttemptLogicalRows(t, store)
	candidateBefore, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	installDeferredAttemptCommitFailure(
		t,
		store,
		"CREATE TEMP TRIGGER fail_finalize_commit AFTER INSERT ON main.attempt_events WHEN NEW.kind='retired-success' BEGIN INSERT INTO attempt_commit_child(id) VALUES(103); END",
	)
	result, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	requireErrorMetadata(t, err, ErrStorage, StageFinalize, ReasonCommitUnknown)
	assert.Equal(t, Finalization{}, result)
	assert.True(t, store.needsReadback)
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Floor{}, floor)
	assert.False(t, store.needsReadback)
	loaded, err = store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptMayHaveSubmitted, loaded.Lifecycle)
	assert.Equal(t, OutcomeCurrent, loaded.Outcome)
	assert.Equal(t, before, readAttemptLogicalRows(t, store))
	candidateAfter, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, candidateBefore, candidateAfter)
	removeDeferredAttemptCommitFailure(t, store, "fail_finalize_commit")
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	_, present, err = reopened.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	loaded, err = reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err = reopened.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
	require.NoError(t, err)
	result, err = reopened.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredSuccess, result.Attempt.Lifecycle)
	assert.Equal(t, uint64(0), result.Floor.Sequence)
}

func TestPublicationAttemptAbandonCommitRollbackAllowsRealRetryAfterReadback(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { _ = store.Close() })
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	current := attemptView(f, f.observation(1), false)
	before := readAttemptLogicalRows(t, store)
	candidateBefore, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	proposal, err := store.PrepareAbandon(ctx, attempt.ID, &current)
	require.NoError(t, err)
	installDeferredAttemptCommitFailure(
		t,
		store,
		"CREATE TEMP TRIGGER fail_abandon_commit AFTER INSERT ON main.attempt_evidence WHEN NEW.role='outcome' BEGIN INSERT INTO attempt_commit_child(id) VALUES(104); END",
	)
	result, err := store.AbandonAttempt(ctx, attempt.ID, proposal.StateToken, &current, proposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageAbandon, ReasonCommitUnknown)
	assert.Equal(t, Attempt{}, result)
	assert.True(t, store.needsReadback)
	_, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.False(t, store.needsReadback)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptMayHaveSubmitted, loaded.Lifecycle)
	assert.Equal(t, OutcomeUnresolved, loaded.Outcome)
	assert.Equal(t, before, readAttemptLogicalRows(t, store))
	candidateAfter, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, candidateBefore, candidateAfter)
	removeDeferredAttemptCommitFailure(t, store, "fail_abandon_commit")
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	_, present, err = reopened.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	fresh, err := reopened.PrepareAbandon(ctx, attempt.ID, &current)
	require.NoError(t, err)
	result, err = reopened.AbandonAttempt(ctx, attempt.ID, fresh.StateToken, &current, fresh.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, result.Lifecycle)
	assert.Equal(t, OutcomeCurrent, result.Outcome)
}

func installDeferredAttemptCommitFailure(t *testing.T, store *Store, trigger string) {
	t.Helper()
	for _, statement := range []string{
		"CREATE TEMP TABLE attempt_commit_parent(id INTEGER PRIMARY KEY)",
		"CREATE TEMP TABLE attempt_commit_child(id INTEGER REFERENCES attempt_commit_parent(id) DEFERRABLE INITIALLY DEFERRED)",
		trigger,
	} {
		_, err := store.db.ExecContext(context.Background(), statement)
		require.NoError(t, err)
	}
}

func removeDeferredAttemptCommitFailure(t *testing.T, store *Store, triggerName string) {
	t.Helper()
	for _, statement := range []string{"DROP TRIGGER " + triggerName, "DROP TABLE attempt_commit_child", "DROP TABLE attempt_commit_parent"} {
		_, err := store.db.ExecContext(context.Background(), statement)
		require.NoError(t, err)
	}
}

func createAndSubmitPreparationForFaultTest(
	t *testing.T,
	store *Store,
	candidate CandidateInput,
	view SuppliedRepositoryView,
	review LocalReviewContext,
) Attempt {
	t.Helper()
	ctx := context.Background()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, uploadProposal.StateToken, view, review, uploadProposal.Confirmation)
	require.NoError(t, err)
	return attempt
}

func commitThenReturnError(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return err
	}
	return errors.New("commit canary")
}

func TestSubmittedTerminalAbandonEvidenceWritesRollbackTogether(t *testing.T) {
	triggers := []struct {
		role string
		ddl  string
	}{
		{
			"outcome",
			"CREATE TEMP TRIGGER fail_abandon_outcome BEFORE INSERT ON main.attempt_evidence WHEN NEW.role='outcome' BEGIN SELECT RAISE(ABORT,'abandon-outcome-canary'); END",
		},
		{
			"retirement",
			"CREATE TEMP TRIGGER fail_abandon_retirement BEFORE INSERT ON main.attempt_evidence WHEN NEW.role='retirement' BEGIN SELECT RAISE(ABORT,'abandon-retirement-canary'); END",
		},
	}
	for _, fault := range triggers {
		t.Run(fault.role, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, directory := newStore(t, f)
			candidate := attemptCandidate(f, 0)
			empty := attemptView(f, f.observation(1), true)
			review := attemptReview()
			attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
			current := attemptView(f, f.observation(1), false)
			proposal, err := store.PrepareAbandon(ctx, attempt.ID, &current)
			require.NoError(t, err)
			before := readAttemptLogicalRows(t, store)
			_, err = store.db.ExecContext(ctx, fault.ddl)
			require.NoError(t, err)
			result, err := store.AbandonAttempt(ctx, attempt.ID, proposal.StateToken, &current, proposal.Confirmation)
			requireErrorMetadata(t, err, ErrStorage, StageAbandon, ReasonIO)
			assert.Equal(t, Attempt{}, result)
			assert.NotContains(t, err.Error(), "-canary")
			assert.Equal(t, before, readAttemptLogicalRows(t, store))
			loaded, err := store.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, AttemptMayHaveSubmitted, loaded.Lifecycle)
			assert.Equal(t, OutcomeUnresolved, loaded.Outcome)
			triggerName := "fail_abandon_" + fault.role
			_, err = store.db.ExecContext(ctx, "DROP TRIGGER "+triggerName)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			_, err = reopened.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			fresh, err := reopened.PrepareAbandon(ctx, attempt.ID, &current)
			require.NoError(t, err)
			retired, err := reopened.AbandonAttempt(ctx, attempt.ID, fresh.StateToken, &current, fresh.Confirmation)
			require.NoError(t, err)
			assert.Equal(t, OutcomeCurrent, retired.Outcome)
			assertOutcomeRetirementProofs(t, reopened, attempt.ID, OutcomeCurrent)
			assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
		})
	}
}

func TestPublicationAttemptFinalizeStatementFailuresRollbackAllRows(t *testing.T) {
	triggers := []struct {
		name string
		ddl  string
	}{
		{
			"accepted-record",
			"CREATE TEMP TRIGGER abort_final_record BEFORE INSERT ON main.accepted_records BEGIN SELECT RAISE(ABORT,'final-record-canary'); END",
		},
		{
			"accepted-event",
			"CREATE TEMP TRIGGER abort_final_event BEFORE INSERT ON main.accepted_events BEGIN SELECT RAISE(ABORT,'final-event-canary'); END",
		},
		{
			"floor",
			"CREATE TEMP TRIGGER abort_final_floor BEFORE INSERT ON main.active_floor BEGIN SELECT RAISE(ABORT,'final-floor-canary'); END",
		},
		{
			"retained-point",
			"CREATE TEMP TRIGGER abort_final_retained BEFORE INSERT ON main.retained_publications BEGIN SELECT RAISE(ABORT,'final-retained-canary'); END",
		},
		{
			"attempt-state",
			"CREATE TEMP TRIGGER abort_final_attempt BEFORE UPDATE ON main.publication_attempts BEGIN SELECT RAISE(ABORT,'final-attempt-canary'); END",
		},
		{
			"attempt-reference",
			"CREATE TEMP TRIGGER abort_final_ref BEFORE DELETE ON main.attempt_payload_refs BEGIN SELECT RAISE(ABORT,'final-ref-canary'); END",
		},
		{
			"active-slot",
			"CREATE TEMP TRIGGER abort_final_active BEFORE DELETE ON main.active_publication_attempt BEGIN SELECT RAISE(ABORT,'final-active-canary'); END",
		},
		{
			"reservation",
			"CREATE TEMP TRIGGER abort_final_reservation BEFORE DELETE ON main.attempt_reservations BEGIN SELECT RAISE(ABORT,'final-reservation-canary'); END",
		},
		{
			"pending-genesis-delete",
			"CREATE TEMP TRIGGER abort_final_pending_genesis BEFORE DELETE ON main.pending_genesis BEGIN SELECT RAISE(ABORT,'final-pending-genesis-canary'); END",
		},
		{
			"store-meta-revision",
			"CREATE TEMP TRIGGER abort_final_meta_revision BEFORE UPDATE ON main.store_meta WHEN OLD.key='revision' BEGIN SELECT RAISE(ABORT,'final-meta-revision-canary'); END",
		},
		{
			"store-meta-generation",
			"CREATE TEMP TRIGGER abort_final_meta_generation BEFORE UPDATE ON main.store_meta WHEN OLD.key='generation' BEGIN SELECT RAISE(ABORT,'final-meta-generation-canary'); END",
		},
		{
			"store-meta-attempt-mutation",
			"CREATE TEMP TRIGGER abort_final_meta_attempt_mutation BEFORE UPDATE ON main.store_meta WHEN OLD.key='attempt_mutation_revision' BEGIN SELECT RAISE(ABORT,'final-meta-attempt-mutation-canary'); END",
		},
		{
			"attempt-event",
			"CREATE TEMP TRIGGER abort_final_retired_event BEFORE INSERT ON main.attempt_events WHEN NEW.kind='retired-success' BEGIN SELECT RAISE(ABORT,'final-retired-event-canary'); END",
		},
		{
			"outcome-evidence-upsert",
			"CREATE TEMP TRIGGER abort_final_outcome_evidence BEFORE UPDATE ON main.attempt_evidence WHEN NEW.role='outcome' BEGIN SELECT RAISE(ABORT,'final-outcome-evidence-canary'); END",
		},
	}
	for _, test := range triggers {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, directory := newStore(t, f)
			t.Cleanup(func() { _ = store.Close() })
			candidate := attemptCandidate(f, 0)
			empty := attemptView(f, f.observation(1), true)
			review := attemptReview()
			attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
			current := attemptView(f, f.observation(1), false)
			loaded, err := store.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
			require.NoError(t, err)
			candidateBefore, err := store.ReadCandidate(ctx, attempt.ID)
			require.NoError(t, err)
			before := readAttemptLogicalRows(t, store)
			_, err = store.db.ExecContext(ctx, test.ddl)
			require.NoError(t, err)
			finalization, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
			expectedStage := StageFinalize
			if test.name == "accepted-record" {
				expectedStage = StageAccept
			}
			requireErrorMetadata(t, err, ErrStorage, expectedStage, ReasonIO)
			assert.Equal(t, Finalization{}, finalization)
			assert.NotContains(t, err.Error(), "final-")
			assert.Equal(t, before, readAttemptLogicalRows(t, store))
			candidateAfter, err := store.ReadCandidate(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, candidateBefore, candidateAfter)
			_, err = store.db.ExecContext(ctx, "DROP TRIGGER abort_final_"+triggerSuffix(test.name))
			require.NoError(t, err)
			require.NoError(t, store.Close())
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			assert.Equal(t, before, readAttemptLogicalRows(t, reopened))
			floor, present, err := reopened.Load(ctx)
			require.NoError(t, err)
			assert.False(t, present)
			assert.Equal(t, Floor{}, floor)
			loaded, err = reopened.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, AttemptMayHaveSubmitted, loaded.Lifecycle)
			candidateAfter, err = reopened.ReadCandidate(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, candidateBefore, candidateAfter)
			resolution, err = reopened.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
			require.NoError(t, err)
			finalization, err = reopened.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
			require.NoError(t, err)
			assert.Equal(t, AttemptRetiredSuccess, finalization.Attempt.Lifecycle)
			assert.Equal(t, uint64(0), finalization.Floor.Sequence)
		})
	}
}

func triggerSuffix(name string) string {
	switch name {
	case "accepted-record":
		return "record"
	case "accepted-event":
		return "event"
	case "retained-point":
		return "retained"
	case "attempt-state":
		return "attempt"
	case "attempt-reference":
		return "ref"
	case "active-slot":
		return "active"
	case "reservation":
		return "reservation"
	case "pending-genesis-delete":
		return "pending_genesis"
	case "store-meta-revision":
		return "meta_revision"
	case "store-meta-generation":
		return "meta_generation"
	case "store-meta-attempt-mutation":
		return "meta_attempt_mutation"
	case "attempt-event":
		return "retired_event"
	case "outcome-evidence-upsert":
		return "outcome_evidence"
	default:
		return "floor"
	}
}

func readAttemptLogicalRows(t *testing.T, store *Store) map[string]string {
	t.Helper()
	rows := readLogicalRows(t, store.db)
	for _, table := range []string{"publication_attempts", "active_publication_attempt", "pending_genesis", "attempt_events", "attempt_evidence", "payload_objects", "attempt_payload_refs", "retained_publications", "attempt_reservations"} {
		query, err := store.db.QueryContext(context.Background(), "SELECT * FROM "+table+" ORDER BY 1")
		require.NoError(t, err)
		columns, err := query.Columns()
		require.NoError(t, err)
		allRows := make([][]any, 0)
		for query.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for index := range values {
				destinations[index] = &values[index]
			}
			require.NoError(t, query.Scan(destinations...))
			allRows = append(allRows, values)
		}
		assert.NoError(t, query.Err())
		assert.NoError(t, query.Close())
		encoded, err := json.Marshal(allRows)
		require.NoError(t, err)
		rows[table] = string(encoded)
	}
	return rows
}

func TestPublicationReadAcceptedMaterialRefusesReplacedPayloadDirectory(t *testing.T) {
	ctx := context.Background()
	fixture := newAcceptedMaterialDirectoryLinkCase(t)
	require.Equal(t, fixture.rootFD, fixture.store.db.RootFD())
	require.Equal(t, fixture.payloadFD, fixture.store.payloadFD)

	const heldName = "payloads-held"
	const sentinelName = "replacement.sentinel"
	sentinelBytes := []byte("replacement sentinel")
	requireNoEntryAt(t, fixture.store.db.RootFD(), heldName)
	require.NoError(
		t,
		unix.Renameat(fixture.store.db.RootFD(), payloadDirectoryName, fixture.store.db.RootFD(), heldName),
	)
	require.NoError(t, unix.Mkdirat(fixture.store.db.RootFD(), payloadDirectoryName, 0o700))
	require.NoError(t, installAcceptedMaterialReplacementDirectory(fixture, sentinelName, sentinelBytes))

	before, err := observeAcceptedMaterialReplacedDirectory(fixture, heldName, sentinelName, len(sentinelBytes))
	require.NoError(t, err)
	require.Equal(t, fixture.rootIdentity, mustAcceptedMaterialDirectoryIdentity(t, fixture.store.db.RootFD()))
	require.Equal(t, fixture.payloadDirectoryIdentity, before.HeldDescriptor)
	require.Equal(t, fixture.payloadDirectoryIdentity, before.HeldName)
	require.Equal(t, fixture.payloadDirectoryIdentity, before.HeldNameFD)
	require.Equal(t, fixture.healthyPayload, before.HeldPayload)
	require.Equal(t, fixture.healthyPayload, before.HeldNamePayload)
	require.Equal(
		t,
		acceptedMaterialDirectoryIdentity{
			Device: before.NamedPath.Device,
			Inode:  before.NamedPath.Inode,
			UID:    before.NamedPath.UID,
			Mode:   before.NamedPath.Mode,
		},
		before.NamedFD,
	)
	requireAcceptedMaterialPrivateDirectory(t, before.HeldDescriptor)
	requireAcceptedMaterialPrivateDirectory(t, before.HeldName)
	requireAcceptedMaterialPrivateDirectory(t, before.NamedPath)
	requireAcceptedMaterialPrivateDirectory(t, before.NamedFD)
	require.NotEqual(
		t,
		acceptedMaterialDirectoryPair{Device: before.HeldDescriptor.Device, Inode: before.HeldDescriptor.Inode},
		acceptedMaterialDirectoryPair{Device: before.NamedPath.Device, Inode: before.NamedPath.Inode},
	)
	requireAcceptedMaterialPayloadFile(t, before.HeldPayload, fixture.payload)
	requireAcceptedMaterialPayloadFile(t, before.HeldNamePayload, fixture.payload)
	requireAcceptedMaterialPayloadFile(t, before.NamedPayload, fixture.payload)
	require.Equal(t, acceptedMaterialFileState{}, before.HeldSentinel)
	requireAcceptedMaterialRegularFile(t, before.ReplacementSentinel, sentinelBytes, 0o600, 1)

	material, err := fixture.store.ReadAcceptedMaterial(ctx, fixture.fixture.binding, fixture.expectedFloor)
	assert.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonIO)
	afterMaterial, err := observeAcceptedMaterialReplacedDirectory(fixture, heldName, sentinelName, len(sentinelBytes))
	require.NoError(t, err)
	assert.Equal(t, before, afterMaterial)
	assertAcceptedMaterialDirectoryLinkPublicState(t, fixture)

	candidate, err := fixture.store.ReadCandidate(ctx, fixture.attemptID)
	assert.Equal(t, CandidateMaterial{}, candidate)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonIO)
	afterCandidate, err := observeAcceptedMaterialReplacedDirectory(fixture, heldName, sentinelName, len(sentinelBytes))
	require.NoError(t, err)
	assert.Equal(t, before, afterCandidate)
	assertAcceptedMaterialDirectoryLinkPublicState(t, fixture)
}

func TestPublicationReadAcceptedMaterialRefusesPayloadSymlink(t *testing.T) {
	ctx := context.Background()
	fixture := newAcceptedMaterialDirectoryLinkCase(t)
	require.Equal(t, fixture.rootFD, fixture.store.db.RootFD())
	require.Equal(t, fixture.payloadFD, fixture.store.payloadFD)

	const heldName = "payload-held"
	requireNoEntryAt(t, fixture.store.payloadFD, heldName)
	require.NoError(t, unix.Renameat(fixture.store.payloadFD, fixture.basename, fixture.store.payloadFD, heldName))
	require.NoError(t, unix.Symlinkat(heldName, fixture.store.payloadFD, fixture.basename))

	before, err := observeAcceptedMaterialSymlink(fixture, heldName)
	require.NoError(t, err)
	require.Equal(t, fixture.payloadDirectoryIdentity, before.Directory.HeldDescriptor)
	require.Equal(t, fixture.payloadDirectoryIdentity, before.Directory.NamedPath)
	requireAcceptedMaterialPrivateDirectory(t, before.Directory.HeldDescriptor)
	require.Equal(t, fixture.healthyPayload.Device, before.HeldPayload.Device)
	require.Equal(t, fixture.healthyPayload.Inode, before.HeldPayload.Inode)
	require.Equal(t, uint32(unix.S_IFLNK), before.Link.Mode&uint32(unix.S_IFMT))
	require.Equal(t, heldName, before.Link.Target)
	require.Equal(t, int64(len(heldName)), before.Link.Size)
	require.Equal(t, uint32(os.Geteuid()), before.Link.UID)
	requireAcceptedMaterialPayloadFile(t, before.HeldPayload, fixture.payload)

	material, err := fixture.store.ReadAcceptedMaterial(ctx, fixture.fixture.binding, fixture.expectedFloor)
	assert.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialUnsafe)
	afterMaterial, err := observeAcceptedMaterialSymlink(fixture, heldName)
	require.NoError(t, err)
	assert.Equal(t, before, afterMaterial)
	assertAcceptedMaterialDirectoryLinkPublicState(t, fixture)

	candidate, err := fixture.store.ReadCandidate(ctx, fixture.attemptID)
	assert.Equal(t, CandidateMaterial{}, candidate)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateUnsafe)
	afterCandidate, err := observeAcceptedMaterialSymlink(fixture, heldName)
	require.NoError(t, err)
	assert.Equal(t, before, afterCandidate)
	assertAcceptedMaterialDirectoryLinkPublicState(t, fixture)
}

func TestPublicationReadAcceptedMaterialRefusesPayloadHardLink(t *testing.T) {
	ctx := context.Background()
	fixture := newAcceptedMaterialDirectoryLinkCase(t)
	require.Equal(t, fixture.rootFD, fixture.store.db.RootFD())
	require.Equal(t, fixture.payloadFD, fixture.store.payloadFD)

	const aliasName = "payload.alias"
	requireNoEntryAt(t, fixture.store.payloadFD, aliasName)
	require.NoError(t, unix.Linkat(fixture.store.payloadFD, fixture.basename, fixture.store.payloadFD, aliasName, 0))

	before, err := observeAcceptedMaterialHardLink(fixture, aliasName)
	require.NoError(t, err)
	require.Equal(t, fixture.payloadDirectoryIdentity, before.Directory.HeldDescriptor)
	require.Equal(t, fixture.payloadDirectoryIdentity, before.Directory.NamedPath)
	requireAcceptedMaterialPrivateDirectory(t, before.Directory.HeldDescriptor)
	require.Equal(t, fixture.healthyPayload.Device, before.Canonical.Device)
	require.Equal(t, fixture.healthyPayload.Inode, before.Canonical.Inode)
	requireAcceptedMaterialRegularFile(t, before.Canonical, fixture.payload, 0o600, 2)
	requireAcceptedMaterialRegularFile(t, before.Alias, fixture.payload, 0o600, 2)
	require.Equal(
		t,
		acceptedMaterialDirectoryPair{Device: before.Canonical.Device, Inode: before.Canonical.Inode},
		acceptedMaterialDirectoryPair{Device: before.Alias.Device, Inode: before.Alias.Inode},
	)

	material, err := fixture.store.ReadAcceptedMaterial(ctx, fixture.fixture.binding, fixture.expectedFloor)
	assert.Equal(t, AcceptedMaterial{}, material)
	requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialUnsafe)
	afterMaterial, err := observeAcceptedMaterialHardLink(fixture, aliasName)
	require.NoError(t, err)
	assert.Equal(t, before, afterMaterial)
	assertAcceptedMaterialDirectoryLinkPublicState(t, fixture)

	candidate, err := fixture.store.ReadCandidate(ctx, fixture.attemptID)
	assert.Equal(t, CandidateMaterial{}, candidate)
	requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateUnsafe)
	afterCandidate, err := observeAcceptedMaterialHardLink(fixture, aliasName)
	require.NoError(t, err)
	assert.Equal(t, before, afterCandidate)
	assertAcceptedMaterialDirectoryLinkPublicState(t, fixture)
}

type acceptedMaterialDirectoryLinkCase struct {
	fixture                  fixture
	store                    *Store
	directory                string
	attemptID                [16]byte
	candidate                CandidateInput
	expectedFloor            Floor
	record                   []byte
	payload                  []byte
	basename                 string
	rootFD                   int
	payloadFD                int
	rootIdentity             acceptedMaterialDirectoryIdentity
	payloadDirectoryIdentity acceptedMaterialDirectoryIdentity
	publicState              acceptedMaterialCustodyState
	logicalRows              map[string]string
	healthyPayload           acceptedMaterialFileState
}

func newAcceptedMaterialDirectoryLinkCase(t *testing.T) *acceptedMaterialDirectoryLinkCase {
	t.Helper()
	fixture := newFixture(t, BackendPublicRepo)
	fixture.appendRecord(t, 0)
	require.NotEmpty(t, fixture.payload)
	require.GreaterOrEqual(t, len(fixture.payload), 2)

	candidate := attemptCandidate(fixture, 0)
	require.NotEmpty(t, acceptedPayload(candidate))
	require.GreaterOrEqual(t, len(acceptedPayload(candidate)), 2)
	require.LessOrEqual(t, uint64(len(acceptedPayload(candidate))), publication.MaxBlobBytes)
	store, directory := newStore(t, fixture)
	t.Cleanup(func() {
		require.NoError(t, store.Close())
	})
	attempt, finalized := acceptedMaterialRevisionFinalizeGenesis(t, store, fixture, candidate)
	expectedFloor := cloneFloor(finalized.Floor)
	record := bytes.Clone(candidate.SnapshotRecord)
	payload := bytes.Clone(acceptedPayload(candidate))
	basename, err := payloadBasenameFromCID(testBlobCID(expectedFloor))
	require.NoError(t, err)
	require.True(t, validPayloadBasename(basename))
	require.Equal(t, payloadBasename(payload), basename)
	require.Equal(t, testBlobSize(expectedFloor), uint64(len(payload)))

	material, err := store.ReadAcceptedMaterial(context.Background(), fixture.binding, expectedFloor)
	require.NoError(t, err)
	require.Equal(t, expectedFloor, material.Floor)
	require.Equal(t, record, material.SnapshotRecord)
	require.Equal(t, payload, acceptedPayload(material))
	publicState := readAcceptedMaterialCustodyState(t, store, attempt.ID, candidate)
	require.Equal(t, expectedFloor, publicState.Floor)
	require.Equal(t, record, publicState.Candidate.SnapshotRecord)
	require.Equal(t, payload, acceptedPayload(publicState.Candidate))
	logicalRows := readAttemptLogicalRows(t, store)

	require.GreaterOrEqual(t, store.db.RootFD(), 0)
	require.GreaterOrEqual(t, store.payloadFD, 0)
	rootIdentity, err := acceptedMaterialDirectoryIdentityFromFD(store.db.RootFD())
	require.NoError(t, err)
	requireAcceptedMaterialPrivateDirectory(t, rootIdentity)
	payloadDirectoryIdentity, err := acceptedMaterialDirectoryIdentityFromFD(store.payloadFD)
	require.NoError(t, err)
	requireAcceptedMaterialPrivateDirectory(t, payloadDirectoryIdentity)
	namedDirectoryIdentity, err := acceptedMaterialDirectoryIdentityAt(store.db.RootFD(), payloadDirectoryName)
	require.NoError(t, err)
	requireAcceptedMaterialPrivateDirectory(t, namedDirectoryIdentity)
	require.Equal(t, payloadDirectoryIdentity, namedDirectoryIdentity)
	physicalPayload, err := observeAcceptedMaterialRegularAt(store.payloadFD, basename, len(payload))
	require.NoError(t, err)
	requireAcceptedMaterialPayloadFile(t, physicalPayload, payload)

	return &acceptedMaterialDirectoryLinkCase{
		fixture: fixture, store: store, directory: directory, attemptID: attempt.ID, candidate: candidate,
		expectedFloor: expectedFloor, record: record, payload: payload, basename: basename,
		rootFD: store.db.RootFD(), payloadFD: store.payloadFD, rootIdentity: rootIdentity,
		payloadDirectoryIdentity: payloadDirectoryIdentity, publicState: publicState, logicalRows: logicalRows,
		healthyPayload: physicalPayload,
	}
}

func assertAcceptedMaterialDirectoryLinkPublicState(t *testing.T, fixture *acceptedMaterialDirectoryLinkCase) {
	t.Helper()
	assert.Equal(t, fixture.rootFD, fixture.store.db.RootFD())
	assert.Equal(t, fixture.payloadFD, fixture.store.payloadFD)
	rootIdentity, err := acceptedMaterialDirectoryIdentityFromFD(fixture.store.db.RootFD())
	require.NoError(t, err)
	assert.Equal(t, fixture.rootIdentity, rootIdentity)
	payloadIdentity, err := acceptedMaterialDirectoryIdentityFromFD(fixture.store.payloadFD)
	require.NoError(t, err)
	assert.Equal(t, fixture.payloadDirectoryIdentity, payloadIdentity)
	assertAcceptedMaterialCustodyPublicState(t, fixture.store, fixture.attemptID, fixture.publicState)
	assert.Equal(t, fixture.logicalRows, readAttemptLogicalRows(t, fixture.store))
	assert.Equal(t, fixture.expectedFloor, fixture.publicState.Floor)
	assert.Equal(t, fixture.record, fixture.candidate.SnapshotRecord)
	assert.Equal(t, fixture.payload, acceptedPayload(fixture.candidate))
}

type acceptedMaterialDirectoryIdentity struct {
	Device uint64
	Inode  uint64
	UID    uint32
	Mode   uint32
}

type acceptedMaterialDirectoryPair struct {
	Device uint64
	Inode  uint64
}

type acceptedMaterialFileState struct {
	Exists bool
	Device uint64
	Inode  uint64
	UID    uint32
	Nlink  uint64
	Mode   uint32
	Size   int64
	Bytes  []byte
}

type acceptedMaterialSymlinkState struct {
	Device uint64
	Inode  uint64
	UID    uint32
	Nlink  uint64
	Mode   uint32
	Size   int64
	Target string
}

type acceptedMaterialDirectoryPairState struct {
	HeldDescriptor acceptedMaterialDirectoryIdentity
	NamedPath      acceptedMaterialDirectoryIdentity
}

type acceptedMaterialReplacedDirectoryState struct {
	HeldDescriptor      acceptedMaterialDirectoryIdentity
	HeldName            acceptedMaterialDirectoryIdentity
	HeldNameFD          acceptedMaterialDirectoryIdentity
	NamedPath           acceptedMaterialDirectoryIdentity
	NamedFD             acceptedMaterialDirectoryIdentity
	HeldPayload         acceptedMaterialFileState
	HeldNamePayload     acceptedMaterialFileState
	NamedPayload        acceptedMaterialFileState
	HeldSentinel        acceptedMaterialFileState
	ReplacementSentinel acceptedMaterialFileState
}

type acceptedMaterialSymlinkNamespaceState struct {
	Directory   acceptedMaterialDirectoryPairState
	Link        acceptedMaterialSymlinkState
	HeldPayload acceptedMaterialFileState
}

type acceptedMaterialHardLinkNamespaceState struct {
	Directory acceptedMaterialDirectoryPairState
	Canonical acceptedMaterialFileState
	Alias     acceptedMaterialFileState
}

func installAcceptedMaterialReplacementDirectory(
	fixture *acceptedMaterialDirectoryLinkCase,
	sentinelName string,
	sentinelBytes []byte,
) (resultErr error) {
	directoryFD, err := unix.Openat(
		fixture.store.db.RootFD(),
		payloadDirectoryName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		return err
	}
	defer func() {
		closeErr := unix.Close(directoryFD)
		if resultErr == nil {
			resultErr = closeErr
		}
	}()
	if err := unix.Fchmod(directoryFD, 0o700); err != nil {
		return err
	}
	if err := createAcceptedMaterialRegularAt(directoryFD, fixture.basename, fixture.payload, 0o600); err != nil {
		return err
	}
	if err := createAcceptedMaterialRegularAt(directoryFD, sentinelName, sentinelBytes, 0o600); err != nil {
		return err
	}
	return unix.Fsync(directoryFD)
}

func createAcceptedMaterialRegularAt(directoryFD int, name string, data []byte, mode uint32) (resultErr error) {
	fd, err := unix.Openat(
		directoryFD,
		name,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		mode,
	)
	if err != nil {
		return err
	}
	defer func() {
		closeErr := unix.Close(fd)
		if resultErr == nil {
			resultErr = closeErr
		}
	}()
	if err := unix.Fchmod(fd, mode); err != nil {
		return err
	}
	if err := writeAcceptedMaterialFixtureBytes(fd, data); err != nil {
		return err
	}
	return unix.Fsync(fd)
}

func writeAcceptedMaterialFixtureBytes(fd int, data []byte) error {
	for offset := 0; offset < len(data); {
		count, err := unix.Write(fd, data[offset:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if count == 0 {
			return io.ErrShortWrite
		}
		offset += count
	}
	return nil
}

func observeAcceptedMaterialReplacedDirectory(
	fixture *acceptedMaterialDirectoryLinkCase,
	heldName, sentinelName string,
	sentinelLength int,
) (state acceptedMaterialReplacedDirectoryState, resultErr error) {
	state.HeldDescriptor, resultErr = acceptedMaterialDirectoryIdentityFromFD(fixture.store.payloadFD)
	if resultErr != nil {
		return state, resultErr
	}
	state.HeldName, resultErr = acceptedMaterialDirectoryIdentityAt(fixture.store.db.RootFD(), heldName)
	if resultErr != nil {
		return state, resultErr
	}
	state.NamedPath, resultErr = acceptedMaterialDirectoryIdentityAt(fixture.store.db.RootFD(), payloadDirectoryName)
	if resultErr != nil {
		return state, resultErr
	}
	heldNameFD, err := unix.Openat(
		fixture.store.db.RootFD(),
		heldName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		return state, err
	}
	defer func() {
		closeErr := unix.Close(heldNameFD)
		if resultErr == nil {
			resultErr = closeErr
		}
	}()
	state.HeldNameFD, resultErr = acceptedMaterialDirectoryIdentityFromFD(heldNameFD)
	if resultErr != nil {
		return state, resultErr
	}
	namedFD, err := unix.Openat(
		fixture.store.db.RootFD(),
		payloadDirectoryName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		return state, err
	}
	defer func() {
		closeErr := unix.Close(namedFD)
		if resultErr == nil {
			resultErr = closeErr
		}
	}()
	state.NamedFD, resultErr = acceptedMaterialDirectoryIdentityFromFD(namedFD)
	if resultErr != nil {
		return state, resultErr
	}
	state.HeldPayload, resultErr = observeAcceptedMaterialRegularAt(
		fixture.store.payloadFD,
		fixture.basename,
		len(fixture.payload),
	)
	if resultErr != nil {
		return state, resultErr
	}
	state.HeldNamePayload, resultErr = observeAcceptedMaterialRegularAt(
		heldNameFD,
		fixture.basename,
		len(fixture.payload),
	)
	if resultErr != nil {
		return state, resultErr
	}
	state.NamedPayload, resultErr = observeAcceptedMaterialRegularAt(namedFD, fixture.basename, len(fixture.payload))
	if resultErr != nil {
		return state, resultErr
	}
	state.HeldSentinel, resultErr = observeAcceptedMaterialRegularAt(heldNameFD, sentinelName, sentinelLength)
	if resultErr != nil {
		return state, resultErr
	}
	state.ReplacementSentinel, resultErr = observeAcceptedMaterialRegularAt(namedFD, sentinelName, sentinelLength)
	if resultErr != nil {
		return state, resultErr
	}
	return state, nil
}

func observeAcceptedMaterialSymlink(
	fixture *acceptedMaterialDirectoryLinkCase,
	heldName string,
) (state acceptedMaterialSymlinkNamespaceState, resultErr error) {
	state.Directory, resultErr = observeAcceptedMaterialDirectoryPair(fixture)
	if resultErr != nil {
		return state, resultErr
	}
	state.Link, resultErr = observeAcceptedMaterialSymlinkAt(fixture.store.payloadFD, fixture.basename, len(heldName))
	if resultErr != nil {
		return state, resultErr
	}
	state.HeldPayload, resultErr = observeAcceptedMaterialRegularAt(
		fixture.store.payloadFD,
		heldName,
		len(fixture.payload),
	)
	return state, resultErr
}

func observeAcceptedMaterialHardLink(
	fixture *acceptedMaterialDirectoryLinkCase,
	aliasName string,
) (state acceptedMaterialHardLinkNamespaceState, resultErr error) {
	state.Directory, resultErr = observeAcceptedMaterialDirectoryPair(fixture)
	if resultErr != nil {
		return state, resultErr
	}
	state.Canonical, resultErr = observeAcceptedMaterialRegularAt(
		fixture.store.payloadFD,
		fixture.basename,
		len(fixture.payload),
	)
	if resultErr != nil {
		return state, resultErr
	}
	state.Alias, resultErr = observeAcceptedMaterialRegularAt(fixture.store.payloadFD, aliasName, len(fixture.payload))
	return state, resultErr
}

func observeAcceptedMaterialDirectoryPair(
	fixture *acceptedMaterialDirectoryLinkCase,
) (acceptedMaterialDirectoryPairState, error) {
	held, err := acceptedMaterialDirectoryIdentityFromFD(fixture.store.payloadFD)
	if err != nil {
		return acceptedMaterialDirectoryPairState{}, err
	}
	named, err := acceptedMaterialDirectoryIdentityAt(fixture.store.db.RootFD(), payloadDirectoryName)
	if err != nil {
		return acceptedMaterialDirectoryPairState{}, err
	}
	return acceptedMaterialDirectoryPairState{HeldDescriptor: held, NamedPath: named}, nil
}

func acceptedMaterialDirectoryIdentityAt(directoryFD int, name string) (acceptedMaterialDirectoryIdentity, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return acceptedMaterialDirectoryIdentity{}, err
	}
	return acceptedMaterialDirectoryIdentityFromStat(&stat), nil
}

func acceptedMaterialDirectoryIdentityFromFD(fd int) (acceptedMaterialDirectoryIdentity, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return acceptedMaterialDirectoryIdentity{}, err
	}
	return acceptedMaterialDirectoryIdentityFromStat(&stat), nil
}

func acceptedMaterialDirectoryIdentityFromStat(stat *unix.Stat_t) acceptedMaterialDirectoryIdentity {
	return acceptedMaterialDirectoryIdentity{Device: stat.Dev, Inode: stat.Ino, UID: stat.Uid, Mode: stat.Mode}
}

func mustAcceptedMaterialDirectoryIdentity(t *testing.T, fd int) acceptedMaterialDirectoryIdentity {
	t.Helper()
	identity, err := acceptedMaterialDirectoryIdentityFromFD(fd)
	require.NoError(t, err)
	return identity
}

func observeAcceptedMaterialRegularAt(
	directoryFD int,
	name string,
	maximumBytes int,
) (state acceptedMaterialFileState, resultErr error) {
	if maximumBytes < 0 || uint64(maximumBytes) > publication.MaxBlobBytes {
		return acceptedMaterialFileState{}, errors.New("invalid fixture read bound")
	}
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return acceptedMaterialFileState{}, nil
	}
	if err != nil {
		return acceptedMaterialFileState{}, err
	}
	defer func() {
		closeErr := unix.Close(fd)
		if resultErr == nil {
			resultErr = closeErr
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return state, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 0 || stat.Size > int64(maximumBytes+1) {
		return state, errors.New("unexpected fixture file metadata")
	}
	buffer := make([]byte, maximumBytes+1)
	offset := 0
	for offset < len(buffer) {
		count, readErr := unix.Pread(fd, buffer[offset:], int64(offset))
		if errors.Is(readErr, unix.EINTR) {
			continue
		}
		if readErr != nil {
			return state, readErr
		}
		if count == 0 {
			break
		}
		offset += count
	}
	if int64(offset) != stat.Size {
		return state, errors.New("fixture file changed while observed")
	}
	state = acceptedMaterialFileState{
		Exists: true, Device: stat.Dev, Inode: stat.Ino, UID: stat.Uid,
		Nlink: stat.Nlink, Mode: stat.Mode, Size: stat.Size, Bytes: bytes.Clone(buffer[:offset]),
	}
	return state, nil
}

func observeAcceptedMaterialSymlinkAt(
	directoryFD int,
	name string,
	maximumTargetBytes int,
) (acceptedMaterialSymlinkState, error) {
	if maximumTargetBytes < 0 || maximumTargetBytes > 4096 {
		return acceptedMaterialSymlinkState{}, errors.New("invalid fixture link bound")
	}
	var stat unix.Stat_t
	if err := unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return acceptedMaterialSymlinkState{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFLNK || stat.Size < 0 || stat.Size > int64(maximumTargetBytes) {
		return acceptedMaterialSymlinkState{}, errors.New("unexpected fixture link metadata")
	}
	buffer := make([]byte, maximumTargetBytes+1)
	count, err := unix.Readlinkat(directoryFD, name, buffer)
	if err != nil {
		return acceptedMaterialSymlinkState{}, err
	}
	if count > maximumTargetBytes || int64(count) != stat.Size {
		return acceptedMaterialSymlinkState{}, errors.New("fixture link changed while observed")
	}
	return acceptedMaterialSymlinkState{
		Device: stat.Dev, Inode: stat.Ino, UID: stat.Uid, Nlink: stat.Nlink,
		Mode: stat.Mode, Size: stat.Size, Target: string(buffer[:count]),
	}, nil
}

func requireNoEntryAt(t *testing.T, directoryFD int, name string) {
	t.Helper()
	var stat unix.Stat_t
	err := unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	require.ErrorIs(t, err, unix.ENOENT)
}

func requireAcceptedMaterialPrivateDirectory(t *testing.T, state acceptedMaterialDirectoryIdentity) {
	t.Helper()
	require.Equal(t, uint32(os.Geteuid()), state.UID)
	require.Equal(t, uint32(unix.S_IFDIR|0o700), state.Mode&uint32(unix.S_IFMT|0o777))
	require.Zero(t, state.Mode&0o7000)
}

func requireAcceptedMaterialPayloadFile(t *testing.T, state acceptedMaterialFileState, payload []byte) {
	t.Helper()
	requireAcceptedMaterialRegularFile(t, state, payload, 0o600, 1)
}

func requireAcceptedMaterialRegularFile(
	t *testing.T,
	state acceptedMaterialFileState,
	expected []byte,
	permissions uint32,
	nlink uint64,
) {
	t.Helper()
	require.True(t, state.Exists)
	require.Equal(t, uint32(os.Geteuid()), state.UID)
	require.Equal(t, uint32(unix.S_IFREG)|permissions, state.Mode&uint32(unix.S_IFMT|0o777))
	require.Zero(t, state.Mode&0o7000)
	require.Equal(t, nlink, state.Nlink)
	require.Equal(t, int64(len(expected)), state.Size)
	require.Equal(t, expected, state.Bytes)
}

func TestPublicationReadAcceptedMaterialRemainsReadableAtManagedObjectCapacity(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	baseCandidate := attemptCandidate(f, 0)
	successorPayload := packFixtureContent(
		t,
		acceptedPayload(baseCandidate),
		[]byte("synthetic successor with independent packed content"),
	)
	successorCandidate := candidateWithPayload(t, attemptCandidate(f, 1), f.binding, successorPayload)
	assertAcceptedMaterialCapacitySuccessor(t, f, baseCandidate, successorCandidate)
	successorWitness := cloneAcceptedMaterialCapacityCandidate(successorCandidate)
	lowSuccessorCandidate := cloneAcceptedMaterialCapacityCandidate(successorWitness)
	positiveSuccessorCandidate := cloneAcceptedMaterialCapacityCandidate(successorWitness)
	require.Equal(t, lowSuccessorCandidate, positiveSuccessorCandidate)
	defaultCustodyBytes := DefaultAttemptLimits().CustodyBytes
	require.LessOrEqual(t, uint64(len(acceptedPayload(baseCandidate))), defaultCustodyBytes)
	require.LessOrEqual(t, uint64(len(acceptedPayload(successorCandidate))), defaultCustodyBytes)
	require.LessOrEqual(
		t,
		uint64(len(acceptedPayload(baseCandidate))+len(acceptedPayload(successorCandidate))),
		defaultCustodyBytes,
	)

	lowOptions := DefaultOpenOptions()
	lowAttemptLimits := DefaultAttemptLimits()
	lowAttemptLimits.ManagedObjects = 1
	lowOptions.AttemptLimits = lowAttemptLimits
	require.Equal(t, DefaultLimits(), lowOptions.PositionLimits)
	require.Equal(t, lowAttemptLimits, lowOptions.AttemptLimits)
	require.Equal(t, uint32(1), lowOptions.AttemptLimits.ManagedObjects)
	require.Equal(t, DefaultAttemptLimits().CustodyBytes, lowOptions.AttemptLimits.CustodyBytes)
	lowDirectory := t.TempDir()
	require.NoError(t, os.Chmod(lowDirectory, 0o700))
	lowStore, err := OpenWithOptions(lowDirectory, f.binding, lowOptions)
	require.NoError(t, err)
	defer lowStore.Close()

	lowAttempt, lowFinalized := acceptedMaterialRevisionFinalizeGenesis(t, lowStore, f, baseCandidate)
	lowFloor := cloneFloor(lowFinalized.Floor)
	require.Equal(t, uint64(0), lowFloor.Sequence)
	require.Equal(t, mustRecordCID(t, baseCandidate.SnapshotRecord), lowFloor.RecordCID)
	require.Equal(t, lowFloor.RecordCID, mustSuccessorParent(t, successorCandidate))
	lowPredecessorView := attemptView(f, f.observation(1), false)
	lowReview := attemptReview()
	lowMaterial, err := lowStore.ReadAcceptedMaterial(ctx, f.binding, lowFloor)
	require.NoError(t, err)
	require.Equal(t, lowFloor, lowMaterial.Floor)
	require.Equal(t, baseCandidate.SnapshotRecord, lowMaterial.SnapshotRecord)
	require.Equal(t, acceptedPayload(baseCandidate), acceptedPayload(lowMaterial))
	lowBefore := readAcceptedMaterialCapacityEvidence(
		t,
		lowStore,
		lowDirectory,
		lowAttempt.ID,
		lowFloor,
		baseCandidate,
		lowAttemptLimits,
	)
	require.Equal(t, int64(1), lowBefore.CatalogCount)
	require.Equal(t, int64(len(acceptedPayload(baseCandidate))), lowBefore.CatalogBytes)
	require.Equal(t, int64(1), lowBefore.RetainedReferences)
	require.Zero(t, lowBefore.AttemptReferences)
	require.Zero(t, lowBefore.ActiveAttempts)
	require.Equal(t, []string{payloadBasename(acceptedPayload(baseCandidate))}, lowBefore.FileNames)

	proposal, err := lowStore.PrepareAttempt(ctx, lowSuccessorCandidate, lowPredecessorView, lowReview)
	assert.Equal(t, AttemptProposal{}, proposal)
	requireErrorMetadata(t, err, ErrLimit, StageAttempt, ReasonCapacity)
	require.Equal(t, successorWitness, lowSuccessorCandidate)
	lowAfterRefusal := readAcceptedMaterialCapacityEvidence(
		t,
		lowStore,
		lowDirectory,
		lowAttempt.ID,
		lowFloor,
		baseCandidate,
		lowAttemptLimits,
	)
	assert.Equal(t, lowBefore, lowAfterRefusal)
	assert.Equal(t, lowBefore.LogicalRows, readAttemptLogicalRows(t, lowStore))

	lowMaterialAfterRefusal, err := lowStore.ReadAcceptedMaterial(ctx, f.binding, lowFloor)
	require.NoError(t, err)
	require.Equal(t, lowFloor, lowMaterialAfterRefusal.Floor)
	require.Equal(t, baseCandidate.SnapshotRecord, lowMaterialAfterRefusal.SnapshotRecord)
	require.Equal(t, acceptedPayload(baseCandidate), acceptedPayload(lowMaterialAfterRefusal))
	lowAfterRead := readAcceptedMaterialCapacityEvidence(
		t,
		lowStore,
		lowDirectory,
		lowAttempt.ID,
		lowFloor,
		baseCandidate,
		lowAttemptLimits,
	)
	assert.Equal(t, lowBefore, lowAfterRead)
	assert.Equal(t, lowBefore.LogicalRows, readAttemptLogicalRows(t, lowStore))

	require.NoError(t, lowStore.Close())
	reopened, err := OpenWithOptions(lowDirectory, f.binding, lowOptions)
	require.NoError(t, err)
	defer reopened.Close()
	reopenedMaterial, err := reopened.ReadAcceptedMaterial(ctx, f.binding, lowFloor)
	require.NoError(t, err)
	require.Equal(t, lowFloor, reopenedMaterial.Floor)
	require.Equal(t, baseCandidate.SnapshotRecord, reopenedMaterial.SnapshotRecord)
	require.Equal(t, acceptedPayload(baseCandidate), acceptedPayload(reopenedMaterial))
	lowAfterReopen := readAcceptedMaterialCapacityEvidence(
		t,
		reopened,
		lowDirectory,
		lowAttempt.ID,
		lowFloor,
		baseCandidate,
		lowAttemptLimits,
	)
	assert.Equal(t, lowBefore, lowAfterReopen)
	assert.Equal(t, lowBefore.LogicalRows, readAttemptLogicalRows(t, reopened))
	require.Equal(t, successorWitness, lowSuccessorCandidate)
	require.Equal(t, lowSuccessorCandidate, positiveSuccessorCandidate)

	positiveOptions := DefaultOpenOptions()
	positiveAttemptLimits := DefaultAttemptLimits()
	positiveAttemptLimits.ManagedObjects = 2
	positiveOptions.AttemptLimits = positiveAttemptLimits
	require.Equal(t, DefaultLimits(), positiveOptions.PositionLimits)
	require.Equal(t, positiveAttemptLimits, positiveOptions.AttemptLimits)
	require.Equal(t, uint32(2), positiveOptions.AttemptLimits.ManagedObjects)
	require.Equal(t, DefaultAttemptLimits().CustodyBytes, positiveOptions.AttemptLimits.CustodyBytes)
	positiveDirectory := t.TempDir()
	require.NoError(t, os.Chmod(positiveDirectory, 0o700))
	positiveStore, err := OpenWithOptions(positiveDirectory, f.binding, positiveOptions)
	require.NoError(t, err)
	defer positiveStore.Close()

	positiveBaseAttempt, positiveFinalized := acceptedMaterialRevisionFinalizeGenesis(
		t,
		positiveStore,
		f,
		baseCandidate,
	)
	positiveFloor := cloneFloor(positiveFinalized.Floor)
	require.Equal(t, uint64(0), positiveFloor.Sequence)
	require.Equal(t, mustRecordCID(t, baseCandidate.SnapshotRecord), positiveFloor.RecordCID)
	require.Equal(t, positiveFloor.RecordCID, mustSuccessorParent(t, successorCandidate))
	require.NotEqual(t, lowFloor.DatabaseID, positiveFloor.DatabaseID)
	require.Equal(t, successorWitness, positiveSuccessorCandidate)
	require.Equal(t, lowSuccessorCandidate, positiveSuccessorCandidate)
	positivePredecessorView := attemptView(f, f.observation(1), false)
	positiveReview := attemptReview()
	positiveHistoryBefore, err := positiveStore.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, positiveHistoryBefore.HasMore)
	require.Len(t, positiveHistoryBefore.Events, 1)
	positivePositionLimitsBefore, positiveAttemptLimitsBefore := readAcceptedMaterialCapacityLimitBytes(
		t,
		positiveStore,
		positiveAttemptLimits,
	)

	positiveProposal, err := positiveStore.PrepareAttempt(
		ctx,
		positiveSuccessorCandidate,
		positivePredecessorView,
		positiveReview,
	)
	require.NoError(t, err)
	require.Equal(t, successorWitness.SnapshotRecord, positiveSuccessorCandidate.SnapshotRecord)
	require.NotNil(t, positiveProposal.CapturedFloor)
	require.Equal(t, positiveFloor, *positiveProposal.CapturedFloor)
	positiveAttempt, err := positiveStore.CreateAttempt(
		ctx,
		positiveProposal.StateToken,
		positiveSuccessorCandidate,
		positivePredecessorView,
		positiveReview,
		positiveProposal.Confirmation,
	)
	require.NoError(t, err)
	require.Equal(t, positiveProposal.AttemptID, positiveAttempt.ID)
	assert.Equal(t, AttemptPrepared, positiveAttempt.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, positiveAttempt.Outcome)
	require.Equal(t, successorWitness, positiveSuccessorCandidate)

	loadedFloor, present, err := positiveStore.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, positiveFloor, loadedFloor)
	positiveHistoryAfter, err := positiveStore.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, positiveHistoryAfter.HasMore)
	assert.Equal(t, positiveHistoryBefore, positiveHistoryAfter)
	loadedPositiveAttempt, err := positiveStore.LoadAttempt(ctx, positiveAttempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptPrepared, loadedPositiveAttempt.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, loadedPositiveAttempt.Outcome)
	positiveAttemptHistory, err := positiveStore.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, positiveAttemptHistory.HasMore)
	require.Len(t, positiveAttemptHistory.Attempts, 2)
	var foundPositiveAttempt bool
	for _, entry := range positiveAttemptHistory.Attempts {
		if entry.ID == positiveAttempt.ID {
			foundPositiveAttempt = true
			assert.Equal(t, AttemptPrepared, entry.Lifecycle)
			assert.Equal(t, OutcomeNotSubmitted, entry.Outcome)
		}
	}
	assert.True(t, foundPositiveAttempt)
	positiveCandidateMaterial, err := positiveStore.ReadCandidate(ctx, positiveAttempt.ID)
	require.NoError(t, err)
	assert.Equal(t, positiveSuccessorCandidate.SnapshotRecord, positiveCandidateMaterial.SnapshotRecord)
	assert.Equal(t, positiveSuccessorCandidate.HeadRecord, positiveCandidateMaterial.HeadRecord)
	assert.Equal(t, acceptedPayload(positiveSuccessorCandidate), acceptedPayload(positiveCandidateMaterial))
	positivePositionLimitsAfter, positiveAttemptLimitsAfter := readAcceptedMaterialCapacityLimitBytes(
		t,
		positiveStore,
		positiveAttemptLimits,
	)
	assert.Equal(t, positivePositionLimitsBefore, positivePositionLimitsAfter)
	assert.Equal(t, positiveAttemptLimitsBefore, positiveAttemptLimitsAfter)
	assertAcceptedMaterialCapacityPositiveInventory(
		t,
		positiveStore,
		positiveDirectory,
		positiveBaseAttempt.ID,
		positiveAttempt.ID,
		positiveFloor,
		baseCandidate,
		positiveSuccessorCandidate,
	)
}

type acceptedMaterialCapacityEvidence struct {
	Public             acceptedMaterialState
	LogicalRows        map[string]string
	CatalogCount       int64
	CatalogBytes       int64
	CatalogCID         []byte
	CatalogSize        int64
	CatalogBasename    string
	RetainedReferences int64
	AttemptReferences  int64
	ActiveAttempts     int64
	AttemptCount       int64
	FileNames          []string
	File               acceptedMaterialPayloadFileState
	PositionLimitBytes []byte
	AttemptLimitBytes  []byte
}

func readAcceptedMaterialCapacityEvidence(
	t *testing.T,
	store *Store,
	directory string,
	attemptID [16]byte,
	expectedFloor Floor,
	expectedCandidate CandidateInput,
	attemptLimits AttemptLimits,
) acceptedMaterialCapacityEvidence {
	t.Helper()
	ctx := context.Background()
	public := acceptedMaterialObservedState(t, store, attemptID)
	require.Equal(t, expectedFloor, public.Floor)
	require.True(t, public.HasFloor)
	require.False(t, public.History.HasMore)
	require.Len(t, public.History.Events, 1)
	require.False(t, public.AttemptHistory.HasMore)
	require.Len(t, public.AttemptHistory.Attempts, 1)
	require.Equal(t, AttemptRetiredSuccess, public.Attempt.Lifecycle)
	require.Equal(t, OutcomeCurrent, public.Attempt.Outcome)
	require.Equal(t, expectedCandidate.SnapshotRecord, public.Candidate.SnapshotRecord)
	require.Equal(t, expectedCandidate.HeadRecord, public.Candidate.HeadRecord)
	require.Equal(t, acceptedPayload(expectedCandidate), acceptedPayload(public.Candidate))

	var catalogCount, catalogBytes int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(size),0) FROM payload_objects").
			Scan(&catalogCount, &catalogBytes),
	)
	require.Equal(t, int64(1), catalogCount)
	var catalogCID []byte
	var catalogSize int64
	var catalogBasename string
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT blob_cid,size,basename FROM payload_objects").
			Scan(&catalogCID, &catalogSize, &catalogBasename),
	)
	require.Equal(t, testBlobCID(expectedFloor), catalogCID)
	require.Equal(t, int64(testBlobSize(expectedFloor)), catalogSize)
	require.Equal(t, int64(testBlobSize(expectedFloor)), catalogBytes)
	wantedBasename, err := payloadBasenameFromCID(testBlobCID(expectedFloor))
	require.NoError(t, err)
	require.True(t, validPayloadBasename(wantedBasename))
	require.Equal(t, wantedBasename, catalogBasename)

	var retainedReferences, attemptReferences, activeAttempts, attemptCount int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications WHERE accepted_revision=?", int64(expectedFloor.Revision)).
			Scan(&retainedReferences),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", attemptID[:]).
			Scan(&attemptReferences),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM active_publication_attempt").Scan(&activeAttempts),
	)
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts").Scan(&attemptCount))
	require.Equal(t, int64(1), retainedReferences)
	require.Zero(t, attemptReferences)
	require.Zero(t, activeAttempts)
	require.Equal(t, int64(1), attemptCount)

	payloadDirectory := filepath.Join(directory, payloadDirectoryName)
	fd, err := unix.Open(
		payloadDirectory,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	require.NoError(t, err)
	var directoryStat unix.Stat_t
	statErr := unix.Fstat(fd, &directoryStat)
	file := os.NewFile(uintptr(fd), payloadDirectoryName)
	fileNames, readErr := file.Readdirnames(2)
	closeErr := file.Close()
	require.NoError(t, statErr)
	require.True(t, readErr == nil || readErr == io.EOF)
	require.NoError(t, closeErr)
	require.Equal(t, uint32(unix.S_IFDIR|0o700), directoryStat.Mode&uint32(unix.S_IFMT|0o777))
	require.Equal(t, uint32(os.Geteuid()), directoryStat.Uid)
	require.Len(t, fileNames, 1)
	sort.Strings(fileNames)
	require.Equal(t, []string{wantedBasename}, fileNames)

	payloadPath := filepath.Join(payloadDirectory, wantedBasename)
	physical, err := observeAcceptedMaterialPayloadFile(payloadPath, int(testBlobSize(expectedFloor)))
	require.NoError(t, err)
	require.True(t, physical.Exists)
	require.Equal(t, acceptedPayload(expectedCandidate), physical.Bytes)
	require.Equal(t, uint32(unix.S_IFREG|0o600), physical.Mode&uint32(unix.S_IFMT|0o777))
	require.Equal(t, uint32(os.Geteuid()), physical.UID)
	require.Equal(t, uint64(1), physical.Nlink)

	positionLimitBytes, attemptLimitBytes := readAcceptedMaterialCapacityLimitBytes(t, store, attemptLimits)
	return acceptedMaterialCapacityEvidence{
		Public: public, LogicalRows: readAttemptLogicalRows(t, store),
		CatalogCount: catalogCount, CatalogBytes: catalogBytes,
		CatalogCID: bytes.Clone(catalogCID), CatalogSize: catalogSize, CatalogBasename: catalogBasename,
		RetainedReferences: retainedReferences, AttemptReferences: attemptReferences,
		ActiveAttempts: activeAttempts, AttemptCount: attemptCount,
		FileNames: append([]string(nil), fileNames...), File: physical,
		PositionLimitBytes: positionLimitBytes, AttemptLimitBytes: attemptLimitBytes,
	}
}

func readAcceptedMaterialCapacityLimitBytes(t *testing.T, store *Store, attemptLimits AttemptLimits) ([]byte, []byte) {
	t.Helper()
	ctx := context.Background()
	positionLimitBytes, err := readValueBounded(ctx, store.db, "limits", 16384)
	require.NoError(t, err)
	attemptLimitBytes, err := readValueBounded(ctx, store.db, "attempt_limits", 16384)
	require.NoError(t, err)
	wantPositionLimitBytes, err := encodeLimits(DefaultLimits())
	require.NoError(t, err)
	wantAttemptLimitBytes, err := encodeAttemptLimits(attemptLimits)
	require.NoError(t, err)
	require.Equal(t, wantPositionLimitBytes, positionLimitBytes)
	require.Equal(t, wantAttemptLimitBytes, attemptLimitBytes)
	return bytes.Clone(positionLimitBytes), bytes.Clone(attemptLimitBytes)
}

func assertAcceptedMaterialCapacityPositiveInventory(
	t *testing.T,
	store *Store,
	directory string,
	baseAttemptID, successorAttemptID [16]byte,
	floor Floor,
	baseCandidate, successorCandidate CandidateInput,
) {
	t.Helper()
	ctx := context.Background()
	var objectCount, objectBytes int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(size),0) FROM payload_objects").
			Scan(&objectCount, &objectBytes),
	)
	assert.Equal(t, int64(2), objectCount)
	assert.Equal(t, int64(len(acceptedPayload(baseCandidate))+len(acceptedPayload(successorCandidate))), objectBytes)
	var matchingObjects int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects WHERE blob_cid IN (?,?)", testBlobCID(floor), blobForCandidate(t, successorCandidate).CID).
			Scan(&matchingObjects),
	)
	assert.Equal(t, int64(2), matchingObjects)

	var retainedReferences, baseAttemptReferences, successorAttemptReferences, activeAttempts, attemptCount int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications WHERE accepted_revision=?", int64(floor.Revision)).
			Scan(&retainedReferences),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", baseAttemptID[:]).
			Scan(&baseAttemptReferences),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", successorAttemptID[:]).
			Scan(&successorAttemptReferences),
	)
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM active_publication_attempt").Scan(&activeAttempts),
	)
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts").Scan(&attemptCount))
	assert.Equal(t, int64(1), retainedReferences)
	assert.Zero(t, baseAttemptReferences)
	assert.Equal(t, int64(1), successorAttemptReferences)
	assert.Equal(t, int64(1), activeAttempts)
	assert.Equal(t, int64(2), attemptCount)

	payloadDirectory := filepath.Join(directory, payloadDirectoryName)
	fileNames := readAcceptedMaterialCapacityDirectoryNames(t, payloadDirectory, 2)
	wantNames := []string{
		payloadBasename(acceptedPayload(baseCandidate)),
		payloadBasename(acceptedPayload(successorCandidate)),
	}
	sort.Strings(wantNames)
	assert.Equal(t, wantNames, fileNames)
	for _, candidate := range []CandidateInput{baseCandidate, successorCandidate} {
		path := filepath.Join(payloadDirectory, payloadBasename(acceptedPayload(candidate)))
		physical, err := observeAcceptedMaterialPayloadFile(path, len(acceptedPayload(candidate)))
		require.NoError(t, err)
		assert.True(t, physical.Exists)
		assert.Equal(t, acceptedPayload(candidate), physical.Bytes)
		assert.Equal(t, uint32(unix.S_IFREG|0o600), physical.Mode&uint32(unix.S_IFMT|0o777))
		assert.Equal(t, uint32(os.Geteuid()), physical.UID)
		assert.Equal(t, uint64(1), physical.Nlink)
	}
}

func readAcceptedMaterialCapacityDirectoryNames(t *testing.T, path string, maximum uint32) []string {
	t.Helper()
	require.Positive(t, maximum)
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	require.NoError(t, err)
	file := os.NewFile(uintptr(fd), filepath.Base(path))
	names, readErr := file.Readdirnames(int(maximum) + 1)
	closeErr := file.Close()
	require.True(t, readErr == nil || readErr == io.EOF)
	require.NoError(t, closeErr)
	require.LessOrEqual(t, uint32(len(names)), maximum)
	sort.Strings(names)
	return names
}

func assertAcceptedMaterialCapacitySuccessor(
	t *testing.T,
	f fixture,
	baseCandidate, successorCandidate CandidateInput,
) {
	t.Helper()
	require.NotEmpty(t, acceptedPayload(baseCandidate))
	require.NotEmpty(t, acceptedPayload(successorCandidate))
	require.NotEqual(t, acceptedPayload(baseCandidate), acceptedPayload(successorCandidate))
	require.NotEqual(t, blobForCandidate(t, baseCandidate).CID, blobForCandidate(t, successorCandidate).CID)
	require.NoError(
		t,
		publication.VerifyPayload(acceptedPayload(successorCandidate), blobForCandidate(t, successorCandidate)),
	)
	_, err := publication.DecodePayload(acceptedPayload(successorCandidate), blobForCandidate(t, successorCandidate))
	require.NoError(t, err)
	baseRecord, err := publication.DecodeSnapshot(baseCandidate.SnapshotRecord)
	require.NoError(t, err)
	baseCID, err := publication.RecordCID(baseCandidate.SnapshotRecord)
	require.NoError(t, err)
	successorRecord, err := publication.DecodeSnapshot(successorCandidate.SnapshotRecord)
	require.NoError(t, err)
	successorCID, err := publication.RecordCID(successorCandidate.SnapshotRecord)
	require.NoError(t, err)
	require.Equal(t, uint64(0), baseRecord.PublicationSeq)
	require.Equal(t, uint64(1), successorRecord.PublicationSeq)
	require.Equal(t, baseCID, successorRecord.Parent)
	require.Equal(t, f.binding.Vault, successorRecord.Vault)
	require.Equal(t, uint64(len(acceptedPayload(successorCandidate))), testBlob(successorRecord).Size)
	require.Equal(t, f.blocks[1].Key, successorCandidate.SnapshotKey)
	wantSuccessorCID, err := publication.RawPayloadCID(acceptedPayload(successorCandidate))
	require.NoError(t, err)
	require.Equal(t, wantSuccessorCID, testBlob(successorRecord).CID)
	wantHead, err := publication.DecodeHead(successorCandidate.HeadRecord)
	require.NoError(t, err)
	require.Equal(t, wantHead.PublicationSeq, successorRecord.PublicationSeq)
	require.Equal(t, wantHead.Vault, successorRecord.Vault)
	require.Equal(t, wantHead.SnapshotCID, successorCID)
}

func mustSuccessorParent(t *testing.T, candidate CandidateInput) []byte {
	t.Helper()
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	return bytes.Clone(record.Parent)
}

func cloneAcceptedMaterialCapacityCandidate(candidate CandidateInput) CandidateInput {
	segments := make([]CandidateSegment, 0, len(candidate.Segments))
	for _, segment := range candidate.Segments {
		cloned := segment
		if segment.Blob != nil {
			blob := *segment.Blob
			blob.CID = bytes.Clone(segment.Blob.CID)
			cloned.Blob = &blob
		}
		cloned.Entries = append([]PayloadEntryReference(nil), segment.Entries...)
		for index := range cloned.Entries {
			cloned.Entries[index].CID = bytes.Clone(segment.Entries[index].CID)
		}
		segments = append(segments, cloned)
	}
	payloads := make([][]byte, 0, len(candidate.Payloads))
	for _, payload := range candidate.Payloads {
		payloads = append(payloads, bytes.Clone(payload))
	}
	return CandidateInput{
		SnapshotKey:    candidate.SnapshotKey,
		SnapshotRecord: bytes.Clone(candidate.SnapshotRecord),
		HeadRecord:     bytes.Clone(candidate.HeadRecord),
		Segments:       segments,
		Payloads:       payloads,
	}
}
