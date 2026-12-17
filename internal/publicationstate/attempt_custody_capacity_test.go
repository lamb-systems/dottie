package publicationstate

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
)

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
