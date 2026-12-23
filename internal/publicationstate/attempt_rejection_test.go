package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
)

func TestRejectAttemptRetiresARejectedSubmissionAndReleasesItsBlock(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)

	submitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, AttemptMayHaveSubmitted, submitted.Lifecycle)
	require.Equal(t, OutcomeUnresolved, submitted.Outcome)
	_, active, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	require.True(t, active)

	rejected, err := store.RejectAttempt(ctx, attempt.ID, submitted.StateDigest)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, rejected.Lifecycle)
	assert.Equal(t, OutcomeRejected, rejected.Outcome)
	assert.Empty(t, rejected.Blocked)
	assert.Equal(t, attempt.ID, rejected.ID)
	assert.NotEqual(t, submitted.StateDigest, rejected.StateDigest)

	_, active, err = store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, active, "the rejected attempt still blocks preparation")
	_, err = store.RejectAttempt(ctx, attempt.ID, rejected.StateDigest)
	requireErrorMetadata(t, err, ErrConsent, StageReject, ReasonTransition)

	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	loaded, err := reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, loaded.Lifecycle)
	assert.Equal(t, OutcomeRejected, loaded.Outcome)
	assert.Equal(t, rejected.StateDigest, loaded.StateDigest)

	page, err := reopened.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.Len(t, page.Attempts, 1)
	assert.Equal(t, OutcomeRejected, page.Attempts[0].Outcome)
	assert.NotEmpty(t, page.Evidence)
}

func TestRejectAttemptRefusesAStaleTokenAndAnUnsubmittedAttempt(t *testing.T) {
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
	created, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, empty, review, proposal.Confirmation)
	require.NoError(t, err)
	require.Equal(t, AttemptPrepared, created.Lifecycle)

	stale := [32]byte{0x01}
	_, err = store.RejectAttempt(ctx, created.ID, stale)
	requireErrorMetadata(t, err, ErrConsent, StageReject, ReasonStale)
	loaded, err := store.LoadAttempt(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptPrepared, loaded.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, loaded.Outcome)
	_, active, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.True(t, active, "a stale rejection token retired the attempt")

	_, err = store.RejectAttempt(ctx, created.ID, loaded.StateDigest)
	requireErrorMetadata(t, err, ErrConsent, StageReject, ReasonTransition)
	unchanged, err := store.LoadAttempt(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, loaded.StateDigest, unchanged.StateDigest)
}

func TestRejectAttemptRefusesAnAttemptWithARecordedPublicationOutcome(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	submitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	current := attemptView(f, f.observation(1), false)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, submitted.StateDigest, current)
	require.NoError(t, err)
	require.Equal(t, OutcomeCurrent, resolution.Outcome)

	_, err = store.RejectAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest)
	requireErrorMetadata(t, err, ErrContinuity, StageReject, ReasonTransition)
	unchanged, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, OutcomeCurrent, unchanged.Outcome)
	assert.Equal(t, AttemptMayHaveSubmitted, unchanged.Lifecycle)
}

func TestAbsentAfterSubmissionStillCannotBeAbandonedOrRejected(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	submitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, submitted.StateDigest, empty)
	require.NoError(t, err)
	require.Equal(t, OutcomeAbsentUnresolved, resolution.Outcome)

	_, err = store.PrepareAbandon(ctx, attempt.ID, &empty)
	requireErrorMetadata(t, err, ErrContinuity, StageAbandon, ReasonSubmittedUnknown)

	rejected, err := store.RejectAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest)
	require.NoError(t, err)
	assert.Equal(t, OutcomeRejected, rejected.Outcome)
	assert.Equal(t, AttemptRetiredAbandoned, rejected.Lifecycle)
}

func TestLogicalBudgetAccountingExactBoundaries(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	observation := f.observation(1)
	validated, err := validateObservation(observation, f.binding, DefaultLimits())
	require.NoError(t, err)
	cacheMetadata, err := canonicalJSON(
		cacheObservationWire{
			Version:           1,
			ObservationDigest: bytes.Clone(validated.observationDigest[:]),
			SuppliedSetDigest: bytes.Clone(validated.setDigest[:]),
			Context:           contextToWire(validated.context),
			Head:              bytes.Clone(validated.head),
			Candidate:         referenceToWire(validated.candidate.ref),
		},
	)
	require.NoError(t, err)
	cacheBytes := recordLogicalBytes(validated.candidate) + uint64(len(cacheMetadata)+32+8)
	limits := DefaultLimits()
	limits.CacheRecordCount = 1
	limits.CacheObservationCount = 1
	limits.CacheLogicalBytes = cacheBytes
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := OpenWithLimits(directory, f.binding, limits)
	require.NoError(t, err)
	_, err = store.RecordObservation(ctx, observation)
	require.NoError(t, err)
	var actualCacheBytes int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT (SELECT COALESCE(SUM(logical_bytes),0) FROM cache_records)+(SELECT COALESCE(SUM(logical_bytes),0) FROM cache_observations)").
			Scan(&actualCacheBytes),
	)
	assert.Equal(t, int64(cacheBytes), actualCacheBytes)
	require.NoError(t, store.Close())

	limits.CacheLogicalBytes = cacheBytes - 1
	directory = t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err = OpenWithLimits(directory, f.binding, limits)
	require.NoError(t, err)
	_, err = store.RecordObservation(ctx, observation)
	require.ErrorIs(t, err, ErrLimit)
	require.NoError(t, store.Close())

	setDigest := validated.setDigest
	var dbid [32]byte
	dbid[0] = 1
	state := stateSnapshot{}
	trace := resolvedTrace{
		refs:    []RecordReference{validated.candidate.ref},
		records: []validatedRecord{validated.candidate},
		stop:    "first_use",
	}
	next := buildFloor(dbid, f.binding, validated, state, trace, ModeFirstUse)
	body, err := makeEventBody(
		ModeFirstUse,
		"",
		nil,
		next,
		trace.refs,
		trace.stop,
		validated.observationDigest,
		setDigest,
	)
	require.NoError(t, err)
	eventDigest := domainHash("systems.lamb.dottie.local-publication-event.v1", body)
	next.AcceptedEventDigest = eventDigest
	encodedFloor, err := encodeFloor(next)
	require.NoError(t, err)
	eventBytes := eventLogicalBytes(body, eventDigest[:], nil, encodedFloor, string(ModeFirstUse), "", trace.stop)
	acceptedBytes := recordLogicalBytes(validated.candidate) + eventBytes
	limits = DefaultLimits()
	limits.AcceptedRecordCount = 1
	limits.AcceptedEventCount = 1
	limits.AcceptedLogicalBytes = acceptedBytes
	directory = t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err = OpenWithLimits(directory, f.binding, limits)
	require.NoError(t, err)
	proposal, err := store.Prepare(ctx, ModeFirstUse, observation, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	var actualAcceptedBytes int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT (SELECT COALESCE(SUM(logical_bytes),0) FROM accepted_records)+(SELECT COALESCE(SUM(logical_bytes),0) FROM accepted_events)").
			Scan(&actualAcceptedBytes),
	)
	assert.Equal(t, int64(acceptedBytes), actualAcceptedBytes)
	require.NoError(t, store.Close())

	limits.AcceptedLogicalBytes = acceptedBytes - 1
	directory = t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err = OpenWithLimits(directory, f.binding, limits)
	require.NoError(t, err)
	proposal, err = store.Prepare(ctx, ModeFirstUse, observation, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.ErrorIs(t, err, ErrLimit)
	_, present, loadErr := store.Load(ctx)
	require.NoError(t, loadErr)
	assert.False(t, present)
	require.NoError(t, store.Close())
}

func TestOpenRejectsUnsafeDatabaseAndDirectoryModesWithoutRepair(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := Open(directory, f.binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	dbPath := filepath.Join(directory, "publication.db")
	require.NoError(t, os.Chmod(dbPath, 0o644))
	_, err = Open(directory, f.binding)
	require.ErrorIs(t, err, ErrInvalid)
	info, err := os.Stat(dbPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	require.NoError(t, os.Chmod(dbPath, 0o600))
	require.NoError(t, os.Chmod(directory, 0o755))
	_, err = Open(directory, f.binding)
	require.ErrorIs(t, err, ErrInvalid)
	info, err = os.Stat(directory)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
}

var legacyPositionsImages = []string{
	filepath.Join("testdata", "positions-v1", "schema1-baseline.db"),
	filepath.Join("testdata", "positions-v2", "schema2-mixed.db"),
	filepath.Join("testdata", "positions-v2", "schema2-pending-genesis.db"),
	filepath.Join("testdata", "positions-v3", "schema3-empty.db"),
	filepath.Join("testdata", "positions-v3", "schema3-upgraded.db"),
}

func legacyPositionsDirectory(t *testing.T) string {
	t.Helper()
	return legacyPositionsDirectoryOf(t, legacyPositionsImages[0])
}

func legacyPositionsDirectoryOf(t *testing.T, source string) string {
	t.Helper()
	raw, err := os.ReadFile(source)
	require.NoError(t, err)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(directory, "publication.db"), raw, 0o600))
	return directory
}

func legacyPositionsBinding() Binding {
	return Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    BackendPublicRepo,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx",
		Vault:      [32]byte{0x09},
	}
}

func TestOpenRefusesALegacyPositionsStoreAsRebuildRequired(t *testing.T) {
	for _, image := range legacyPositionsImages {
		t.Run(filepath.Base(image), func(t *testing.T) {
			requireLegacyStoreRefused(t, image)
		})
	}
}

func TestInspectRefusesALegacyPositionsStoreAsRebuildRequired(t *testing.T) {
	for _, image := range legacyPositionsImages {
		t.Run(filepath.Base(image), func(t *testing.T) {
			requireLegacyInspectionRefused(t, image)
		})
	}
}

func requireLegacyStoreRefused(t *testing.T, image string) {
	t.Helper()
	directory := legacyPositionsDirectoryOf(t, image)
	before, err := os.ReadFile(filepath.Join(directory, "publication.db"))
	require.NoError(t, err)

	_, err = Open(directory, legacyPositionsBinding())
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonRebuildRequired)
	assert.True(t, IsRebuildRequired(err))

	after, err := os.ReadFile(filepath.Join(directory, "publication.db"))
	require.NoError(t, err)
	assert.Equal(t, before, after, "the refused legacy store was modified")
	if info, statErr := os.Lstat(filepath.Join(directory, "publication.db-wal")); statErr == nil {
		assert.Zero(t, info.Size(), "the refused legacy store left a write-ahead log with content")
	}
}

func requireLegacyInspectionRefused(t *testing.T, image string) {
	t.Helper()
	directory := legacyPositionsDirectoryOf(t, image)
	before, err := os.ReadFile(filepath.Join(directory, "publication.db"))
	require.NoError(t, err)

	_, err = Inspect(context.Background(), directory, legacyPositionsBinding())
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonRebuildRequired)

	after, err := os.ReadFile(filepath.Join(directory, "publication.db"))
	require.NoError(t, err)
	assert.Equal(t, before, after, "inspection modified the refused legacy store")
}

func TestInspectKeepsAForeignDatabaseDistinctFromARebuild(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	databasePath := filepath.Join(directory, "publication.db")
	db, err := sql.Open("sqlite", dbDSN(databasePath, false))
	require.NoError(t, err)
	_, err = db.ExecContext(context.Background(), "CREATE TABLE unrelated (value TEXT)")
	require.NoError(t, err)
	var mode string
	require.NoError(t, db.QueryRowContext(context.Background(), "PRAGMA journal_mode=DELETE").Scan(&mode))
	require.NoError(t, db.Close())
	require.NoError(t, os.Chmod(databasePath, 0o600))

	_, err = Inspect(context.Background(), directory, legacyPositionsBinding())
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonSchema)
	assert.False(t, IsRebuildRequired(err), "a foreign database was reported as a legacy store")
}

func TestARefusedLegacyStoreKeepsItsLiveJournalAndBackups(t *testing.T) {
	directory := legacyPositionsDirectory(t)
	raw, err := os.ReadFile(filepath.Join("testdata", "journals-v2", "schema2-pending.db"))
	require.NoError(t, err)
	journalPath := filepath.Join(directory, journalDatabaseName)
	require.NoError(t, os.WriteFile(journalPath, raw, 0o600))
	backups := journalBackupCount(t, journalPath)
	require.Equal(t, int64(1), backups, "the fixture does not carry a preimage")

	_, err = Open(directory, legacyPositionsBinding())
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonRebuildRequired)

	live, err := LiveJournalRows(directory)
	require.NoError(t, err)
	assert.Equal(t, int64(1), live, "the refused legacy store discarded a live journal row")
	assert.Equal(t, backups, journalBackupCount(t, journalPath), "the refused store discarded a preimage")

	after, err := os.ReadFile(journalPath)
	require.NoError(t, err)
	assert.Equal(t, raw, after, "the refused store modified the journal")
}

func journalBackupCount(t *testing.T, path string) int64 {
	t.Helper()
	db, err := sql.Open("sqlite", dbDSN(path, true))
	require.NoError(t, err)
	defer func() { assert.NoError(t, db.Close()) }()
	count, err := queryInt64(context.Background(), db, "SELECT count(*) FROM backups")
	require.NoError(t, err)
	return count
}

func TestDatabaseIDPairRejectsCrossStoreAndRecreatedStoreReplay(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	storeA, _ := newStore(t, f)
	defer storeA.Close()
	observation := f.observation(1)
	proposalA := prepareFirstUse(t, storeA, observation, f.payload)
	storeB, storeBDir := newStore(t, f)
	proposalB := prepareFirstUse(t, storeB, observation, f.payload)
	_, err := storeB.Accept(ctx, ModeFirstUse, proposalA.StateToken, observation, f.payload, proposalA.Confirmation)
	requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonStale)
	_, present, err := storeB.Load(ctx)
	require.NoError(t, err)
	require.False(t, present)
	oldStoreBID := storeB.databaseID
	require.NoError(t, storeB.Close())
	for _, name := range []string{"publication.db", "publication.db-wal", "publication.db-shm", "publication.db.lock"} {
		removeErr := os.Remove(filepath.Join(storeBDir, name))
		require.True(t, removeErr == nil || errors.Is(removeErr, os.ErrNotExist))
	}
	recreated, err := Open(storeBDir, f.binding)
	require.NoError(t, err)
	defer recreated.Close()
	assert.NotEqual(t, oldStoreBID, recreated.databaseID)
	_, err = recreated.Accept(ctx, ModeFirstUse, proposalB.StateToken, observation, f.payload, proposalB.Confirmation)
	requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonStale)
	freshProposal, err := recreated.Prepare(ctx, ModeFirstUse, observation, f.payload)
	require.NoError(t, err)
	freshFloor, err := recreated.Accept(
		ctx,
		ModeFirstUse,
		freshProposal.StateToken,
		observation,
		f.payload,
		freshProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), freshFloor.Generation)
	assert.NotEqual(t, oldStoreBID, freshFloor.DatabaseID)
	firstFloor, err := storeA.Accept(
		ctx,
		ModeFirstUse,
		proposalA.StateToken,
		observation,
		f.payload,
		proposalA.Confirmation,
	)
	require.NoError(t, err)
	assert.NotEqual(t, storeA.databaseID, storeB.databaseID)
	alternate := fixtureRecord(t, f, 0, nil, 0x71)
	alternateObservation := singleRecordObservation(t, f, alternate)
	replacement, err := storeA.Prepare(ctx, ModeReplaceFloor, alternateObservation, f.payload)
	require.NoError(t, err)
	_, err = storeA.Accept(
		ctx,
		ModeReplaceFloor,
		replacement.StateToken,
		alternateObservation,
		f.payload,
		replacement.Confirmation,
	)
	require.NoError(t, err)
	back, err := storeA.Prepare(ctx, ModeReplaceFloor, observation, f.payload)
	require.NoError(t, err)
	assert.Equal(t, ReasonFork, back.Reason)
	finalFloor, err := storeA.Accept(ctx, ModeReplaceFloor, back.StateToken, observation, f.payload, back.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, firstFloor.Sequence, finalFloor.Sequence)
	assert.Equal(t, firstFloor.RecordCID, finalFloor.RecordCID)
	assert.Equal(t, uint64(3), finalFloor.Generation)
	assert.Equal(t, firstFloor.DatabaseID, finalFloor.DatabaseID)
	_, err = storeA.Accept(ctx, ModeFirstUse, proposalA.StateToken, observation, f.payload, proposalA.Confirmation)
	requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonStale)
	loaded, present, err := storeA.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, finalFloor, loaded)
}

func TestABAAcceptedAdvanceTokenIsStaleAfterReturningToSamePosition(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	original := f.observation(1)
	first := prepareFirstUse(t, store, original, f.payload)
	firstFloor, err := store.Accept(ctx, ModeFirstUse, first.StateToken, original, f.payload, first.Confirmation)
	require.NoError(t, err)
	advanceToken, err := store.Prepare(ctx, ModeAdvance, original, f.payload)
	require.NoError(t, err)
	assert.Equal(t, "same", advanceToken.Stop)
	alternate := fixtureRecord(t, f, 0, nil, 0x71)
	alternateObs := singleRecordObservation(t, f, alternate)
	replacement, err := store.Prepare(ctx, ModeReplaceFloor, alternateObs, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(
		ctx,
		ModeReplaceFloor,
		replacement.StateToken,
		alternateObs,
		f.payload,
		replacement.Confirmation,
	)
	require.NoError(t, err)
	back, err := store.Prepare(ctx, ModeReplaceFloor, original, f.payload)
	require.NoError(t, err)
	assert.Equal(t, ReasonFork, back.Reason)
	final, err := store.Accept(ctx, ModeReplaceFloor, back.StateToken, original, f.payload, back.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, firstFloor.RecordCID, final.RecordCID)
	assert.Equal(t, uint64(3), final.Revision)
	assert.Equal(t, uint64(3), final.Generation)
	before := readLogicalRows(t, store.db)
	result, err := store.Accept(ctx, ModeAdvance, advanceToken.StateToken, original, f.payload, [32]byte{})
	requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonStale)
	assert.Equal(t, Floor{}, result)
	assert.Equal(t, before, readLogicalRows(t, store.db))
	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, final, loaded)
}

func TestPublicationAttemptUploadCanRepeatBeforeSubmissionAfterReadbackAndRestart(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	firstProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	store.commitTransaction = func(tx *sql.Tx) error {
		if err := tx.Commit(); err != nil {
			return err
		}
		return errors.New("commit canary")
	}
	first, err := store.BeginUpload(ctx, attempt.ID, firstProposal.StateToken, view, review, firstProposal.Confirmation)
	requireErrorMetadata(t, err, ErrStorage, StageDispatch, ReasonCommitUnknown)
	assert.Equal(t, UploadMaterial{}, first)
	loadedFloor, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Floor{}, loadedFloor)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, loaded.Lifecycle)
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	_, err = reopened.BeginUpload(ctx, attempt.ID, firstProposal.StateToken, view, review, firstProposal.Confirmation)
	requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonStale)
	freshProposal, err := reopened.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
	var beforeCore []byte
	require.NoError(
		t,
		reopened.db.QueryRowContext(ctx, "SELECT core FROM publication_attempts WHERE attempt_id=?", attempt.ID[:]).
			Scan(&beforeCore),
	)
	repeated, err := reopened.BeginUpload(
		ctx,
		attempt.ID,
		freshProposal.StateToken,
		view,
		review,
		freshProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(repeated))
	var afterCore []byte
	require.NoError(
		t,
		reopened.db.QueryRowContext(ctx, "SELECT core FROM publication_attempts WHERE attempt_id=?", attempt.ID[:]).
			Scan(&afterCore),
	)
	assert.Equal(t, beforeCore, afterCore)
	for range 20 {
		repeatProposal, err := reopened.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
		require.NoError(t, err)
		repeated, err := reopened.BeginUpload(
			ctx,
			attempt.ID,
			repeatProposal.StateToken,
			view,
			review,
			repeatProposal.Confirmation,
		)
		require.NoError(t, err)
		assert.Equal(t, acceptedPayload(candidate), acceptedPayload(repeated))
	}
	var eventCount int
	require.NoError(
		t,
		reopened.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_events WHERE attempt_id=?", attempt.ID[:]).
			Scan(&eventCount),
	)
	assert.Equal(t, 2, eventCount)

	submissionProposal, err := reopened.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, view, review)
	require.NoError(t, err)
	_, err = reopened.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		view,
		review,
		submissionProposal.Confirmation,
	)
	require.NoError(t, err)
	_, err = reopened.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonTransition)
}

func TestPublicationAttemptReviewRevisionsInvalidateAtoBtoA(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	reviewA := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, reviewA)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, reviewA, proposal.Confirmation)
	require.NoError(t, err)
	reviewB := reviewA
	reviewB.SelectionDigest[0] = 3
	reviewB.SelectionRevision = 2
	_, err = store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, reviewB)
	requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonStale)
	reviewA.SelectionRevision = 3
	_, err = store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, reviewA)
	requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonStale)
}

func bindingDirectoryFixture(t *testing.T) (string, Binding) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "publication-state")
	binding := Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + binding.AccountDID
	return root, binding
}

func createBindingDirectory(t *testing.T, directory string, binding Binding) {
	t.Helper()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := Open(directory, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func vaultName(vault [32]byte) string {
	return hex.EncodeToString(vault[:])
}

func TestReadBindingDirectoriesReportsAnAbsentRoot(t *testing.T) {
	root, _ := bindingDirectoryFixture(t)
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	assert.Empty(t, directories, "an absent root reported a directory")
}

func TestReadBindingDirectoriesReportsTheLegacyRootLayout(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 1, "directory count")
	assert.Equal(t, root, directories[0].Directory, "legacy directory")
	assert.Equal(t, binding.Vault, directories[0].Binding.Vault, "legacy vault")
}

func TestReadBindingDirectoriesReportsOneDirectoryPerVault(t *testing.T) {
	root, first := bindingDirectoryFixture(t)
	second := first
	second.Vault = [32]byte{0x63}
	createBindingDirectory(t, root, first)
	createBindingDirectory(t, filepath.Join(root, vaultName(second.Vault)), second)
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 2, "directory count")
	assert.Equal(t, root, directories[0].Directory, "the legacy directory is reported first")
	assert.Equal(t, first.Vault, directories[0].Binding.Vault, "first vault")
	assert.Equal(t, filepath.Join(root, vaultName(second.Vault)), directories[1].Directory, "second directory")
	assert.Equal(t, second.Vault, directories[1].Binding.Vault, "second vault")
}

func TestReadBindingDirectoriesIgnoresOtherEntries(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "payloads"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "journal.db"), nil, 0o600))
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 1, "an unrelated entry was reported as a vault directory")
	assert.Equal(t, binding.Vault, directories[0].Binding.Vault, "vault")
}

func TestReadBindingDirectoriesReportsAnEmptyVaultDirectoryAsAbsent(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	empty := filepath.Join(root, vaultName([32]byte{0x64}))
	require.NoError(t, os.MkdirAll(empty, 0o700))
	require.NoError(t, os.Chmod(empty, 0o700))
	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 1, "an unprovisioned vault directory was reported")
	assert.Equal(t, root, directories[0].Directory, "legacy directory")
}

func TestReadBindingDirectoriesRefusesAVaultNameThatIsNotADirectory(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	path := filepath.Join(root, vaultName([32]byte{0x65}))
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	directories, err := ReadBindingDirectories(root)
	require.Error(t, err, "a vault-named file was accepted as a vault directory")
	assert.Nil(t, directories, "a refused read returned directories")
}

func TestReadBindingDirectoriesRefusesAnUnsafeRoot(t *testing.T) {
	root, binding := bindingDirectoryFixture(t)
	createBindingDirectory(t, root, binding)
	require.NoError(t, os.Chmod(root, 0o755))
	directories, err := ReadBindingDirectories(root)
	require.Error(t, err, "an unsafe store was reported as readable")
	assert.Nil(t, directories, "a refused read returned directories")
}

func TestReadBindingDirectoriesRefusesARelativeRoot(t *testing.T) {
	directories, err := ReadBindingDirectories("publication-state")
	require.Error(t, err, "a relative root was accepted")
	assert.Nil(t, directories, "a refused read returned directories")
}

func TestJournalLeavesPositionStoreUntouched(t *testing.T) {
	ctx := context.Background()
	fixture := newFixture(t, BackendPublicRepo)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := Open(directory, fixture.binding)
	require.NoError(t, err)
	require.Equal(t, 4, store.schemaVersion)
	require.NoError(t, store.Close())

	before := journalPositionStoreBytes(t, directory)
	require.NotEmpty(t, before)
	assert.Contains(t, before, "publication.db")

	journal, err := OpenJournal(directory)
	require.NoError(t, err)
	preimage := []byte("original")
	entry, err := journal.BeginJournal(ctx, journalTestIntent(preimage, []byte("replacement"), 1))
	require.NoError(t, err)
	_, err = journal.BackupBytes(ctx, *entry.BackupDigest)
	require.NoError(t, err)
	require.NoError(t, journal.CompleteJournal(ctx, entry, ObservedJournalFile([]byte("replacement"))))
	second, err := journal.BeginJournal(ctx, journalTestIntent(nil, []byte("replacement"), 1))
	require.NoError(t, err)
	require.NoError(t, journal.MarkIndeterminate(ctx, second))
	_, err = journal.ResolveInterrupted(ctx, func(JournalEntry) (ObservedFile, error) { return ObservedFile{}, nil })
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	after := journalPositionStoreBytes(t, directory)
	assert.Equal(t, before, after)
	for _, name := range []string{journalDatabaseName, journalLockName} {
		info, statErr := os.Lstat(filepath.Join(directory, name))
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		stat, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, uint32(os.Geteuid()), stat.Uid)
	}

	reopened, err := Open(directory, fixture.binding)
	require.NoError(t, err)
	assert.Equal(t, 4, reopened.schemaVersion)
	_, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	require.NoError(t, reopened.Close())
}

func journalPositionStoreBytes(t *testing.T, directory string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	files := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() || journalFile(entry.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		require.NoError(t, err)
		info, err := entry.Info()
		require.NoError(t, err)
		files[entry.Name()] = string(data) + "|" + info.Mode().String()
	}
	return files
}

func journalFile(name string) bool {
	return name == journalDatabaseName || name == journalLockName || name == journalWalName || name == journalShmName ||
		name == journalLeaseName
}

const journalTestDirectory = "/home/synthetic/config"

func journalTestVault() [32]byte {
	var vault [32]byte
	vault[0] = 1
	return vault
}

func journalTestAnchor() JournalAnchor {
	return JournalAnchor{Path: journalTestDirectory, Device: 42, Inode: 7}
}

func journalTestIntent(preimage, postimage []byte, seenFloorRevision uint64) JournalIntent {
	intent := JournalIntent{
		Vault:             journalTestVault(),
		Operation:         "apply",
		DestinationDir:    journalTestDirectory,
		DestinationPath:   "init.lua",
		Anchor:            journalTestAnchor(),
		Postimage:         ObservedJournalFile(postimage),
		SeenFloorRevision: seenFloorRevision,
	}
	if preimage != nil {
		observed := ObservedJournalFile(preimage)
		intent.Preimage = &observed
		intent.PreimageBytes = append([]byte(nil), preimage...)
	}
	return intent
}

func TestPublicationAttemptDispatchResolveFinalizeAndRetain(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, empty, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, empty, review, proposal.Confirmation)
	require.NoError(t, err)

	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, empty, review)
	require.NoError(t, err)
	upload, err := store.BeginUpload(
		ctx,
		attempt.ID,
		uploadProposal.StateToken,
		empty,
		review,
		uploadProposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(upload))
	assert.Equal(t, attempt.ID, upload.AttemptID)
	started, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptUploadStarted, started.Lifecycle)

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
	assert.True(t, submission.SnapshotCreateOnly)
	assert.True(t, submission.RequiresAtomicBatch)
	assert.True(t, submission.RequiresCreateExclude)
	assert.True(t, submission.HeadCreate)
	assert.Equal(t, candidate.SnapshotRecord, submission.SnapshotRecord)
	mayHaveSubmitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, AttemptMayHaveSubmitted, mayHaveSubmitted.Lifecycle)
	page, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.Len(t, page.Attempts, 1)
	require.NotEmpty(t, page.Evidence)
	assert.Equal(t, "submission", page.Evidence[0].Role)

	current := attemptView(f, f.observation(1), false)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, mayHaveSubmitted.StateDigest, current)
	require.NoError(t, err)
	assert.Equal(t, OutcomeCurrent, resolution.Outcome)
	finalized, err := store.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredSuccess, finalized.Attempt.Lifecycle)
	assert.Equal(t, OutcomeCurrent, finalized.Attempt.Outcome)
	assert.Equal(t, uint64(0), finalized.Floor.Sequence)
	active, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Attempt{}, active)
	var retained int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications").Scan(&retained))
	assert.Equal(t, 1, retained)
	var attemptRefs int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs").Scan(&attemptRefs))
	assert.Equal(t, 0, attemptRefs)
	info, err := os.Stat(filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload)))
	require.NoError(t, err)
	assert.Equal(t, int64(len(f.payload)), info.Size())
	retainedMaterial, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(retainedMaterial))
	loaded, hasFloor, err := store.Load(ctx)
	require.NoError(t, err)
	assert.True(t, hasFloor)
	assert.Equal(t, finalized.Floor, loaded)
}

func TestPublicationAttemptAdmissionRejectsMalformedJoinsWithoutCustodyMutation(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	cases := []struct {
		name      string
		candidate CandidateInput
		view      SuppliedRepositoryView
	}{
		{
			"wrong-key",
			func() CandidateInput { value := candidate; value.SnapshotKey = "0000000000000001"; return value }(),
			view,
		},
		{"wrong-head-binding", func() CandidateInput {
			value := candidate
			record, err := publication.DecodeSnapshot(value.SnapshotRecord)
			require.NoError(t, err)
			record.PublicationID[15] = 0x7f
			otherRecord, err := publication.EncodeSnapshot(record)
			require.NoError(t, err)
			otherCID, err := publication.RecordCID(otherRecord)
			require.NoError(t, err)
			value.HeadRecord, err = publication.EncodeHead(
				publication.HeadRecord{
					SchemaVersion:  publication.SchemaVersion,
					Vault:          f.binding.Vault,
					PublicationSeq: 0,
					SnapshotCID:    otherCID,
				},
			)
			require.NoError(t, err)
			return value
		}(), view},
		{"malformed-hash-matching-payload", func() CandidateInput {
			return candidateWithPayload(t, candidate, f.binding, []byte("not a packed snapshot payload"))
		}(), view},
		{"wrong-origin", candidate, func() SuppliedRepositoryView {
			value := view
			value.Origin.AccountDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			value.Origin.Repository = "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			return value
		}()},
		{"wrong-scope", candidate, func() SuppliedRepositoryView {
			value := view
			value.Scope = ViewScopeDedicatedSpace
			return value
		}()},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := store.PrepareAttempt(ctx, test.candidate, test.view, review)
			require.Error(t, err)
			var attempts int
			require.NoError(
				t,
				store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts").Scan(&attempts),
			)
			assert.Equal(t, 0, attempts)
			_, statErr := os.Stat(filepath.Join(directory, payloadDirectoryName))
			assert.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	_, err = store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, [32]byte{})
	requireErrorMetadata(t, err, ErrConsent, StageAttempt, ReasonConfirmation)
	_, statErr := os.Stat(filepath.Join(directory, payloadDirectoryName))
	assert.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestNeverSubmittedAbandonmentDoesNotRequireCurrentPublicationPolicy(t *testing.T) {
	for _, lifecycle := range []string{"prepared", "upload-started", "may-have-submitted"} {
		t.Run(lifecycle, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendSpaces)
			f.appendRecord(t, 0)
			store, _ := newStore(t, f)
			defer store.Close()
			candidate := attemptCandidate(f, 0)
			empty := attemptView(f, f.observation(1), true)
			review := attemptReview()
			proposal, err := store.PrepareAttempt(ctx, candidate, empty, review)
			require.NoError(t, err)
			attempt, err := store.CreateAttempt(
				ctx,
				proposal.StateToken,
				candidate,
				empty,
				review,
				proposal.Confirmation,
			)
			require.NoError(t, err)
			if lifecycle != "prepared" {
				uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, empty, review)
				require.NoError(t, err)
				_, err = store.BeginUpload(
					ctx,
					attempt.ID,
					uploadProposal.StateToken,
					empty,
					review,
					uploadProposal.Confirmation,
				)
				require.NoError(t, err)
			}
			if lifecycle == "may-have-submitted" {
				submissionProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, empty, review)
				require.NoError(t, err)
				_, err = store.BeginSubmission(
					ctx,
					attempt.ID,
					submissionProposal.StateToken,
					empty,
					review,
					submissionProposal.Confirmation,
				)
				require.NoError(t, err)
			}
			broadened := cloneSuppliedView(empty)
			broadened.SuppliedContext.Policy.OwnerOnly = false
			_, err = store.PrepareAbandon(ctx, attempt.ID, &broadened)
			require.ErrorIs(t, err, ErrInvalid)
			if lifecycle == "may-have-submitted" {
				policyChanged := cloneSuppliedView(empty)
				policyChanged.SuppliedContext.Policy.Revision = "new-policy-revision"
				loaded, err := store.LoadAttempt(ctx, attempt.ID)
				require.NoError(t, err)
				_, err = store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, policyChanged)
				requireErrorMetadata(t, err, ErrContinuity, StageResolve, ReasonContext)
				_, err = store.PrepareAbandon(ctx, attempt.ID, nil)
				requireErrorMetadata(t, err, ErrContinuity, StageAbandon, ReasonSubmittedUnknown)
				return
			}
			abandon, err := store.PrepareAbandon(ctx, attempt.ID, nil)
			require.NoError(t, err)
			retired, err := store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, nil, abandon.Confirmation)
			require.NoError(t, err)
			assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
		})
	}
}

func attemptCandidate(f fixture, sequence uint64) CandidateInput {
	block := f.blocks[sequence]
	observation := f.observation(int(sequence + 1))
	segments, payloads := fixtureCandidateSegments(block.Raw, f.payload)
	return CandidateInput{
		SnapshotKey:    block.Key,
		SnapshotRecord: bytes.Clone(block.Raw),
		HeadRecord:     bytes.Clone(observation.Head),
		Segments:       segments,
		Payloads:       payloads,
	}
}

func fixtureCandidateSegments(recordRaw, payload []byte) ([]CandidateSegment, [][]byte) {
	record, err := publication.DecodeSnapshot(recordRaw)
	if err != nil || len(record.Segments) == 0 {
		return nil, nil
	}
	segments := make([]CandidateSegment, 0, len(record.Segments))
	payloads := make([][]byte, 0, len(record.Segments))
	for _, segment := range record.Segments {
		item := CandidateSegment{TargetID: segment.Target.ID, Form: summaryOfSegment(segment).Form}
		switch segment.Form {
		case publication.SegmentFormPacked:
			blob := segment.Blob
			item.Blob = &blob
			payloads = append(payloads, bytes.Clone(payload))
		case publication.SegmentFormEntries:
			for _, entry := range segment.Entries {
				item.Entries = append(item.Entries, PayloadEntryReference{
					Path: entry.Path, CID: bytes.Clone(entry.Blob.CID), Size: entry.Size,
				})
			}
			payloads = append(payloads, nil)
		case publication.SegmentFormSettings:
			item.SettingsDigest = summaryOfSegment(segment).Settings
			payloads = append(payloads, nil)
		default:
			return nil, nil
		}
		segments = append(segments, item)
	}
	return segments, payloads
}

func attemptView(f fixture, observation Observation, empty bool) SuppliedRepositoryView {
	scope := ViewScopeWholeRepository
	if f.binding.Backend == BackendSpaces {
		scope = ViewScopeDedicatedSpace
	}
	view := SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           scope,
		SuppliedContext: cloneContext(observation.SuppliedContext),
	}
	if !empty {
		view.Head = bytes.Clone(observation.Head)
		view.Snapshots = cloneSnapshotBlocks(observation.Snapshots)
	}
	return view
}

func attemptReview() LocalReviewContext {
	var review LocalReviewContext
	review.SelectionDigest[0] = 1
	review.ApprovalDigest[0] = 2
	review.SelectionRevision = 1
	review.ApprovalRevision = 1
	return review
}

func TestAttemptHistoryLoweredPageBytesKeepsByIDConflictReadAvailable(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	attemptLimits := DefaultAttemptLimits()
	attemptLimits.HistoryPageBytes = 2048
	store, _ := openAttemptStoreWithAttemptLimits(t, f, DefaultLimits(), attemptLimits)
	defer store.Close()

	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	conflict := competingGenesisView(t, f)
	abandon, err := store.PrepareAbandon(ctx, attempt.ID, &conflict)
	require.NoError(t, err)
	retired, err := store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, &conflict, abandon.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLostFence, retired.Outcome)

	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	firstConflict, present, err := store.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, conflict.Head, firstConflict.Head)

	var roleCount int
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_evidence WHERE attempt_id=?", attempt.ID[:]).
			Scan(&roleCount),
	)
	assert.Equal(t, 3, roleCount)
	attemptJSON, err := canonicalJSON(loaded)
	require.NoError(t, err)
	assert.Less(t, uint64(len(attemptJSON)), attemptLimits.HistoryPageBytes)

	var evidenceBytes int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(length(body)+32),0) FROM attempt_evidence WHERE attempt_id=?", attempt.ID[:]).
			Scan(&evidenceBytes),
	)
	var submissionBody []byte
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT body FROM attempt_events WHERE attempt_id=? AND kind='may-have-submitted'", attempt.ID[:]).
			Scan(&submissionBody),
	)
	var submissionEvent attemptEventWire
	require.NoError(t, strictJSON(submissionBody, &submissionEvent))
	aggregateEntryBytes := uint64(len(attemptJSON)) + uint64(evidenceBytes) + uint64(len(submissionEvent.Evidence)+32)
	assert.Greater(t, aggregateEntryBytes, attemptLimits.HistoryPageBytes)

	page, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	requireErrorMetadata(t, err, ErrLimit, StageHistory, ReasonCapacity)
	assert.Equal(t, AttemptPage{}, page)
	loadedAfter, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, loaded.StateDigest, loadedAfter.StateDigest)
	conflictAfter, present, err := store.ReadFirstConflict(ctx, attempt.ID)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, firstConflict.ID, conflictAfter.ID)
	assert.Equal(t, firstConflict.Evidence, conflictAfter.Evidence)
}

func TestMissingAcceptedRecordRefusesLoadHistoryAndReopen(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, dir := newStore(t, f)
	observation := f.observation(1)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	floor, err := store.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	_, err = store.db.ExecContext(ctx, "DELETE FROM accepted_records WHERE cid=?", floor.RecordCID)
	require.NoError(t, err)
	_, present, err := store.Load(ctx)
	requireErrorMetadata(t, err, ErrSchema, StageLoad, ReasonCorrupt)
	assert.False(t, present)
	page, err := store.History(ctx, 0, 10)
	requireErrorMetadata(t, err, ErrSchema, StageHistory, ReasonCorrupt)
	assert.Equal(t, HistoryPage{}, page)
	require.NoError(t, store.Close())
	_, err = Open(dir, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonCorrupt)
}

func TestTamperedEventAndFloorRefuseWithoutPartialHistory(t *testing.T) {
	for _, name := range []string{"event", "missing-event", "floor"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, dir := newStore(t, f)
			observation := f.observation(1)
			proposal := prepareFirstUse(t, store, observation, f.payload)
			_, err := store.Accept(
				ctx,
				ModeFirstUse,
				proposal.StateToken,
				observation,
				f.payload,
				proposal.Confirmation,
			)
			require.NoError(t, err)
			switch name {
			case "event":
				_, err = store.db.ExecContext(ctx, "UPDATE accepted_events SET body=? WHERE revision=1", []byte(`{}`))
			case "missing-event":
				_, err = store.db.ExecContext(ctx, "DELETE FROM accepted_events WHERE revision=1")
			default:
				_, err = store.db.ExecContext(ctx, "UPDATE active_floor SET floor=? WHERE singleton=1", []byte(`{}`))
			}
			require.NoError(t, err)
			page, historyErr := store.History(ctx, 0, 10)
			requireErrorMetadata(t, historyErr, ErrSchema, StageHistory, ReasonCorrupt)
			assert.Equal(t, HistoryPage{}, page)
			_, present, loadErr := store.Load(ctx)
			requireErrorMetadata(t, loadErr, ErrSchema, StageLoad, ReasonCorrupt)
			assert.False(t, present)
			require.NoError(t, store.Close())
			_, openErr := Open(dir, f.binding)
			requireErrorMetadata(t, openErr, ErrSchema, StageOpen, ReasonCorrupt)
		})
	}
}

func TestAcceptRollsBackOnFloorAndMetadataAbort(t *testing.T) {
	for _, test := range []struct{ name, create, drop, canary string }{
		{name: "floor", create: "CREATE TEMP TRIGGER fail_floor BEFORE INSERT ON main.active_floor BEGIN SELECT RAISE(ABORT,'floor-stage-canary'); END", drop: "DROP TRIGGER fail_floor", canary: "floor-stage-canary"},
		{name: "metadata", create: "CREATE TEMP TRIGGER fail_revision BEFORE UPDATE ON main.store_meta WHEN OLD.key='revision' BEGIN SELECT RAISE(ABORT,'metadata-stage-canary'); END", drop: "DROP TRIGGER fail_revision", canary: "metadata-stage-canary"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, dir := newStore(t, f)
			observation := f.observation(1)
			proposal := prepareFirstUse(t, store, observation, f.payload)
			_, err := store.RecordObservation(ctx, observation)
			require.NoError(t, err)
			before := readLogicalRows(t, store.db)
			_, err = store.db.ExecContext(ctx, test.create)
			require.NoError(t, err)
			floor, err := store.Accept(
				ctx,
				ModeFirstUse,
				proposal.StateToken,
				observation,
				f.payload,
				proposal.Confirmation,
			)
			requireErrorMetadata(t, err, ErrStorage, StageAccept, ReasonIO)
			assert.Equal(t, Floor{}, floor)
			assertErrorRedacted(t, err, test.canary)
			assert.Equal(t, before, readLogicalRows(t, store.db))
			_, err = store.db.ExecContext(ctx, test.drop)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			reopened, err := Open(dir, f.binding)
			require.NoError(t, err)
			_, present, err := reopened.Load(ctx)
			require.NoError(t, err)
			assert.False(t, present)
			_, err = reopened.Accept(
				ctx,
				ModeFirstUse,
				proposal.StateToken,
				observation,
				f.payload,
				proposal.Confirmation,
			)
			require.NoError(t, err)
			require.NoError(t, reopened.Close())
		})
	}
}

func TestInstallProvisionalMovesTheStoreOnce(t *testing.T) {
	root := t.TempDir()
	binding := Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx", Backend: BackendPublicRepo,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx", Vault: [32]byte{0x71},
	}
	source, err := ProvisionalDirectory(root, binding)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(source, 0o700))
	require.NoError(t, os.Chmod(source, 0o700))
	store, err := Open(source, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	destination := filepath.Join(root, "installed")

	require.NoError(t, InstallProvisional(source, destination, binding))
	stored, err := ReadBinding(destination)
	require.NoError(t, err)
	assert.Equal(t, binding, stored)
	_, err = os.Lstat(source)
	require.ErrorIs(t, err, os.ErrNotExist)

	again, err := ProvisionalDirectory(root, binding)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(again, 0o700))
	require.NoError(t, os.Chmod(again, 0o700))
	store, err = Open(again, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	require.Error(t, InstallProvisional(again, destination, binding))
}

func TestProvisionalDirectoryIsBindingSpecific(t *testing.T) {
	root := t.TempDir()
	first := Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx", Backend: BackendPublicRepo,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx", Vault: [32]byte{0x72},
	}
	second := first
	second.KeyLayout = publication.KeyLayoutExtra
	firstDirectory, err := ProvisionalDirectory(root, first)
	require.NoError(t, err)
	secondDirectory, err := ProvisionalDirectory(root, second)
	require.NoError(t, err)
	assert.NotEqual(t, firstDirectory, secondDirectory)
}

func TestPublicationAttemptConfirmationIsDatabaseBoundAndIDsAreNeverReused(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	storeA, _ := newStore(t, f)
	candidate := attemptCandidate(f, 0)
	view := attemptView(f, f.observation(1), true)
	review := attemptReview()
	proposalA, err := storeA.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	storeB, directoryB := newStore(t, f)
	defer storeB.Close()
	freshB, err := storeB.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	assert.NotEqual(t, proposalA.StateToken, freshB.StateToken)
	_, err = storeB.CreateAttempt(ctx, proposalA.StateToken, candidate, view, review, proposalA.Confirmation)
	requireErrorMetadata(t, err, ErrConsent, StageAttempt, ReasonStale)
	_, statErr := os.Stat(filepath.Join(directoryB, payloadDirectoryName))
	require.ErrorIs(t, statErr, os.ErrNotExist)
	attempt, err := storeA.CreateAttempt(ctx, proposalA.StateToken, candidate, view, review, proposalA.Confirmation)
	require.NoError(t, err)
	abandon, err := storeA.PrepareAbandon(ctx, attempt.ID, nil)
	require.NoError(t, err)
	_, err = storeA.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, nil, abandon.Confirmation)
	require.NoError(t, err)
	_, err = storeA.PrepareAttempt(ctx, candidate, view, review)
	requireErrorMetadata(t, err, ErrConsent, StageAttempt, ReasonStale)
	assert.NotEqual(t, [32]byte{}, storeA.databaseID)
	assert.NotEqual(t, storeA.databaseID, storeB.databaseID)
	require.NoError(t, storeA.Close())
}

func TestHistoryPageIncludesHeldFloorRecordForReturnedJoin(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	store, _ := newStore(t, f)
	defer store.Close()
	initial := f.observation(1)
	proposal := prepareFirstUse(t, store, initial, f.payload)
	_, err := store.Accept(ctx, ModeFirstUse, proposal.StateToken, initial, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	candidate := f.observation(2)
	advance, err := store.Prepare(ctx, ModeAdvance, candidate, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeAdvance, advance.StateToken, candidate, f.payload, [32]byte{})
	require.NoError(t, err)
	page, err := store.History(ctx, 1, 1)
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	oldCID, err := publication.RecordCID(f.blocks[0].Raw)
	require.NoError(t, err)
	oldRaw := findHistoryRaw(t, page, oldCID)
	assert.Equal(t, f.blocks[0].Raw, oldRaw)
	current := findHistoryRaw(t, page, page.Events[0].Trace[0].CID)
	assert.NoError(t, publication.VerifySuccessor(oldRaw, current, page.Events[0].Trace[0].Key))
}
