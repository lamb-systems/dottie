package publicationstate

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
)

type incomingNoOpState struct {
	rows       map[string]string
	references [][]any
	mutation   uint64
	durable    uint64
}

func incomingNoOpCapture(t *testing.T, ctx context.Context, store *Store) incomingNoOpState {
	t.Helper()
	return incomingNoOpState{
		rows:       readAttemptLogicalRows(t, store),
		references: b8IncomingRows(t, ctx, store.db),
		mutation:   store.attemptMutationRevision,
		durable:    intakeDurableMutation(t, ctx, store),
	}
}

func requireIncomingNoOpUnchanged(
	t *testing.T,
	ctx context.Context,
	store *Store,
	accepted Floor,
	state incomingNoOpState,
) {
	t.Helper()
	require.Equal(t, state.rows, readAttemptLogicalRows(t, store))
	require.Equal(t, state.references, b8IncomingRows(t, ctx, store.db))
	assert.Equal(t, state.mutation, store.attemptMutationRevision)
	assert.Equal(t, state.durable, intakeDurableMutation(t, ctx, store))
	assert.False(t, store.needsReadback)
	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, accepted, loaded)
}

func incomingNoOpAcceptedMaterial(t *testing.T) (*Store, fixture, string, Floor, Proposal) {
	t.Helper()
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	observation := f.observation(1)
	first := prepareFirstUse(t, store, observation, f.payload)
	accepted, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		first.StateToken,
		observation,
		f.payload,
		first.Confirmation,
	)
	require.NoError(t, err)
	proposal, err := store.Prepare(ctx, ModeAdvance, observation, f.payload)
	require.NoError(t, err)
	require.Equal(t, "same", proposal.Stop)
	return store, f, directory, accepted, proposal
}

func incomingFinalizedNoOpMaterial(t *testing.T) (*Store, fixture, string, Finalization, Proposal) {
	t.Helper()
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	_, finalized := acceptedMaterialRevisionFinalizeGenesis(t, store, f, attemptCandidate(f, 0))
	observation := f.observation(1)
	proposal, err := store.Prepare(ctx, ModeAdvance, observation, f.payload)
	require.NoError(t, err)
	require.Equal(t, "same", proposal.Stop)
	return store, f, directory, finalized, proposal
}

func incomingNoOpIntake(ctx context.Context, store *Store, f fixture, proposal Proposal) (Floor, error) {
	return store.AcceptMaterial(ctx, ModeAdvance, proposal.StateToken, f.observation(1), f.payload, [32]byte{})
}

func TestAcceptMaterialNoOpValidatesSelectedBytes(t *testing.T) {
	t.Run("healthy no-op", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, accepted, proposal := incomingNoOpAcceptedMaterial(t)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		require.NoError(t, err)
		assert.Equal(t, accepted, floor)
		require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_material_refs"))
		require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
		assert.False(t, store.needsReadback)
		loaded, present, err := store.Load(ctx)
		require.NoError(t, err)
		require.True(t, present)
		assert.Equal(t, accepted, loaded)
		file, err := observeAcceptedMaterialPayloadFile(
			filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload)),
			len(f.payload),
		)
		require.NoError(t, err)
		require.True(t, file.Exists)
		assert.Equal(t, f.payload, file.Bytes)
	})

	t.Run("missing selected file", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, accepted, proposal := incomingNoOpAcceptedMaterial(t)
		path := filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload))
		t.Cleanup(func() { assert.NoError(t, os.WriteFile(path, f.payload, 0o600)) })
		require.NoError(t, os.Remove(path))
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialMissing)
		requireIncomingNoOpUnchanged(t, ctx, store, accepted, state)
		_, statErr := os.Lstat(path)
		require.ErrorIs(t, statErr, os.ErrNotExist)
		entries, err := os.ReadDir(filepath.Join(directory, payloadDirectoryName))
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	t.Run("same-size corrupt file", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, accepted, proposal := incomingNoOpAcceptedMaterial(t)
		path := filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload))
		corrupt := bytes.Clone(f.payload)
		corrupt[0] ^= 0xff
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		require.NoError(t, err)
		written, writeErr := file.WriteAt(corrupt[:1], 0)
		syncErr := file.Sync()
		closeErr := file.Close()
		require.NoError(t, writeErr)
		require.Equal(t, 1, written)
		require.NoError(t, syncErr)
		require.NoError(t, closeErr)
		damaged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, damaged.Exists)
		assert.Equal(t, corrupt, damaged.Bytes)
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialCorrupt)
		requireIncomingNoOpUnchanged(t, ctx, store, accepted, state)
		unchanged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, unchanged.Exists)
		assert.Equal(t, damaged, unchanged)
	})

	t.Run("unsafe selected mode", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, accepted, proposal := incomingNoOpAcceptedMaterial(t)
		path := filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(path, 0o600)) })
		require.NoError(t, os.Chmod(path, 0o644))
		damaged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, damaged.Exists)
		assert.Equal(t, uint32(0o644), damaged.Mode&0o777)
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialUnsafe)
		requireIncomingNoOpUnchanged(t, ctx, store, accepted, state)
		unchanged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, unchanged.Exists)
		assert.Equal(t, damaged, unchanged)
		assert.Equal(t, uint32(0o644), unchanged.Mode&0o777)
	})

	t.Run("linked selected object", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, accepted, proposal := incomingNoOpAcceptedMaterial(t)
		path := filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload))
		secondLink := filepath.Join(t.TempDir(), "second-link")
		require.NoError(t, os.Link(path, secondLink))
		t.Cleanup(func() { assert.NoError(t, os.Remove(secondLink)) })
		damaged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, damaged.Exists)
		require.Equal(t, uint64(2), damaged.Nlink)
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialUnsafe)
		requireIncomingNoOpUnchanged(t, ctx, store, accepted, state)
		unchanged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, unchanged.Exists)
		assert.Equal(t, damaged, unchanged)
		require.Equal(t, uint64(2), unchanged.Nlink)
	})

	t.Run("truncated selected file", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, accepted, proposal := incomingNoOpAcceptedMaterial(t)
		path := filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload))
		t.Cleanup(func() { assert.NoError(t, os.WriteFile(path, f.payload, 0o600)) })
		truncated := f.payload[:len(f.payload)-1]
		require.NoError(t, os.WriteFile(path, truncated, 0o600))
		damaged, err := observeAcceptedMaterialPayloadFile(path, len(truncated))
		require.NoError(t, err)
		require.True(t, damaged.Exists)
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialUnsafe)
		requireIncomingNoOpUnchanged(t, ctx, store, accepted, state)
		unchanged, err := observeAcceptedMaterialPayloadFile(path, len(truncated))
		require.NoError(t, err)
		require.True(t, unchanged.Exists)
		assert.Equal(t, damaged, unchanged)
		assert.Equal(t, truncated, unchanged.Bytes)
	})
}

func TestAcceptMaterialNoOpValidatesFinalizedOwnerBytes(t *testing.T) {
	t.Run("healthy no-op", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, finalized, proposal := incomingFinalizedNoOpMaterial(t)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		require.NoError(t, err)
		assert.Equal(t, finalized.Floor, floor)
		require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
		require.Zero(t, b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_material_refs"))
		file, err := observeAcceptedMaterialPayloadFile(
			filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload)),
			len(f.payload),
		)
		require.NoError(t, err)
		require.True(t, file.Exists)
		assert.Equal(t, f.payload, file.Bytes)
	})

	t.Run("missing selected file", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, finalized, proposal := incomingFinalizedNoOpMaterial(t)
		path := filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload))
		t.Cleanup(func() { assert.NoError(t, os.WriteFile(path, f.payload, 0o600)) })
		require.NoError(t, os.Remove(path))
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialMissing)
		requireIncomingNoOpUnchanged(t, ctx, store, finalized.Floor, state)
		_, statErr := os.Lstat(path)
		require.ErrorIs(t, statErr, os.ErrNotExist)
		entries, err := os.ReadDir(filepath.Join(directory, payloadDirectoryName))
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	t.Run("same-size corrupt file", func(t *testing.T) {
		ctx := context.Background()
		store, f, directory, finalized, proposal := incomingFinalizedNoOpMaterial(t)
		path := filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload))
		corrupt := bytes.Clone(f.payload)
		corrupt[0] ^= 0xff
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		require.NoError(t, err)
		written, writeErr := file.WriteAt(corrupt[:1], 0)
		syncErr := file.Sync()
		closeErr := file.Close()
		require.NoError(t, writeErr)
		require.Equal(t, 1, written)
		require.NoError(t, syncErr)
		require.NoError(t, closeErr)
		damaged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, damaged.Exists)
		assert.Equal(t, corrupt, damaged.Bytes)
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialCorrupt)
		requireIncomingNoOpUnchanged(t, ctx, store, finalized.Floor, state)
		unchanged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, unchanged.Exists)
		assert.Equal(t, damaged, unchanged)
	})
}

func TestAcceptMaterialNoOpDirectoryValidation(t *testing.T) {
	t.Run("healthy after reopen", func(t *testing.T) {
		ctx := context.Background()
		f := newFixture(t, BackendPublicRepo)
		f.appendRecord(t, 0)
		store, directory := newStore(t, f)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		observation := f.observation(1)
		first := prepareFirstUse(t, store, observation, f.payload)
		accepted, err := store.AcceptMaterial(
			ctx,
			ModeFirstUse,
			first.StateToken,
			observation,
			f.payload,
			first.Confirmation,
		)
		require.NoError(t, err)
		require.GreaterOrEqual(t, store.payloadFD, 0)
		require.NoError(t, store.Close())

		reopened, err := Open(directory, f.binding)
		require.NoError(t, err)
		if reopened != nil {
			t.Cleanup(func() { assert.NoError(t, reopened.Close()) })
		}
		require.NotNil(t, reopened)
		require.Equal(t, -1, reopened.payloadFD)
		proposal, err := reopened.Prepare(ctx, ModeAdvance, observation, f.payload)
		require.NoError(t, err)
		require.Equal(t, "same", proposal.Stop)
		require.Equal(t, -1, reopened.payloadFD)

		floor, err := reopened.AcceptMaterial(ctx, ModeAdvance, proposal.StateToken, observation, f.payload, [32]byte{})
		require.NoError(t, err)
		assert.Equal(t, accepted, floor)
		require.GreaterOrEqual(t, reopened.payloadFD, 0)
		require.Equal(t, int64(1), b8Count(t, ctx, reopened.db, "SELECT COUNT(*) FROM accepted_material_refs"))
		require.Equal(t, int64(1), b8Count(t, ctx, reopened.db, "SELECT COUNT(*) FROM payload_objects"))
		material, err := reopened.ReadAcceptedMaterial(ctx, f.binding, floor)
		require.NoError(t, err)
		assert.Equal(t, floor, material.Floor)
		assert.Equal(t, f.blocks[0].Raw, material.SnapshotRecord)
		assert.Equal(t, f.payload, acceptedPayload(material))
	})

	t.Run("pinned directory replaced", func(t *testing.T) {
		ctx := context.Background()
		f := newFixture(t, BackendPublicRepo)
		f.appendRecord(t, 0)
		store, directory := newStore(t, f)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		observation := f.observation(1)
		first := prepareFirstUse(t, store, observation, f.payload)
		accepted, err := store.AcceptMaterial(
			ctx,
			ModeFirstUse,
			first.StateToken,
			observation,
			f.payload,
			first.Confirmation,
		)
		require.NoError(t, err)
		require.GreaterOrEqual(t, store.payloadFD, 0)
		proposal, err := store.Prepare(ctx, ModeAdvance, observation, f.payload)
		require.NoError(t, err)
		require.Equal(t, "same", proposal.Stop)

		payloadDirectory := filepath.Join(directory, payloadDirectoryName)
		heldDirectory := filepath.Join(directory, "payloads-held")
		require.NoError(t, os.Rename(payloadDirectory, heldDirectory))
		t.Cleanup(func() {
			assert.NoError(t, os.RemoveAll(payloadDirectory))
			assert.NoError(t, os.Rename(heldDirectory, payloadDirectory))
		})
		require.NoError(t, os.Mkdir(payloadDirectory, 0o700))
		name := payloadBasename(f.payload)
		held, err := observeAcceptedMaterialPayloadFile(filepath.Join(heldDirectory, name), len(f.payload))
		require.NoError(t, err)
		require.True(t, held.Exists)
		state := incomingNoOpCapture(t, ctx, store)

		floor, err := incomingNoOpIntake(ctx, store, f, proposal)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonIO)
		requireIncomingNoOpUnchanged(t, ctx, store, accepted, state)

		replaced, err := os.ReadDir(payloadDirectory)
		require.NoError(t, err)
		assert.Empty(t, replaced)
		kept, err := os.ReadDir(heldDirectory)
		require.NoError(t, err)
		require.Len(t, kept, 1)
		assert.Equal(t, name, kept[0].Name())
		unchanged, err := observeAcceptedMaterialPayloadFile(filepath.Join(heldDirectory, name), len(f.payload))
		require.NoError(t, err)
		require.True(t, unchanged.Exists)
		assert.Equal(t, held, unchanged)
		require.GreaterOrEqual(t, store.payloadFD, 0)
	})

	t.Run("absent payload directory", func(t *testing.T) {
		ctx := context.Background()
		f := newFixture(t, BackendPublicRepo)
		f.appendRecord(t, 0)
		store, directory := newStore(t, f)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		observation := f.observation(1)
		first := prepareFirstUse(t, store, observation, f.payload)
		accepted, err := store.AcceptMaterial(
			ctx,
			ModeFirstUse,
			first.StateToken,
			observation,
			f.payload,
			first.Confirmation,
		)
		require.NoError(t, err)
		require.GreaterOrEqual(t, store.payloadFD, 0)
		require.NoError(t, store.Close())

		payloadDirectory := filepath.Join(directory, payloadDirectoryName)
		require.NoError(t, os.RemoveAll(payloadDirectory))

		reopened, err := Open(directory, f.binding)
		require.NoError(t, err)
		if reopened != nil {
			t.Cleanup(func() { assert.NoError(t, reopened.Close()) })
		}
		require.NotNil(t, reopened)
		require.Equal(t, -1, reopened.payloadFD)
		proposal, err := reopened.Prepare(ctx, ModeAdvance, observation, f.payload)
		require.NoError(t, err)
		require.Equal(t, "same", proposal.Stop)
		state := incomingNoOpCapture(t, ctx, reopened)

		floor, err := reopened.AcceptMaterial(ctx, ModeAdvance, proposal.StateToken, observation, f.payload, [32]byte{})
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialMissing)
		requireIncomingNoOpUnchanged(t, ctx, reopened, accepted, state)
		_, statErr := os.Lstat(payloadDirectory)
		assert.ErrorIs(t, statErr, os.ErrNotExist)
	})
}

func TestAcceptMaterialAttachmentPathUnchanged(t *testing.T) {
	t.Run("attaches new payload", func(t *testing.T) {
		ctx := context.Background()
		f := newFixture(t, BackendPublicRepo)
		f.appendRecord(t, 0)
		store, directory := newStore(t, f)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		accepted := incomingMaterialFirstUse(t, store, f)
		unowned, err := store.ReadAcceptedMaterial(ctx, f.binding, accepted)
		assert.Equal(t, AcceptedMaterial{}, unowned)
		requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, ReasonMaterialNotRetained)

		observation := f.observation(1)
		proposal, err := store.Prepare(ctx, ModeAdvance, observation, f.payload)
		require.NoError(t, err)
		require.Equal(t, "same", proposal.Stop)
		floor, err := store.AcceptMaterial(ctx, ModeAdvance, proposal.StateToken, observation, f.payload, [32]byte{})
		require.NoError(t, err)
		assert.Equal(t, accepted, floor)
		require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_material_refs"))
		require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
		file, err := observeAcceptedMaterialPayloadFile(
			filepath.Join(directory, payloadDirectoryName, payloadBasename(f.payload)),
			len(f.payload),
		)
		require.NoError(t, err)
		require.True(t, file.Exists)
		assert.Equal(t, f.payload, file.Bytes)
		material, err := store.ReadAcceptedMaterial(ctx, f.binding, floor)
		require.NoError(t, err)
		assert.Equal(t, floor, material.Floor)
		assert.Equal(t, f.blocks[0].Raw, material.SnapshotRecord)
		assert.Equal(t, f.payload, acceptedPayload(material))
	})

	t.Run("refuses corrupt orphan", func(t *testing.T) {
		ctx := context.Background()
		f := newFixture(t, BackendPublicRepo)
		f.appendRecord(t, 0)
		store, directory := newStore(t, f)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		name := incomingCustodyPlaceOrphan(t, directory, f.payload)
		path := filepath.Join(directory, payloadDirectoryName, name)
		corrupt := bytes.Clone(f.payload)
		corrupt[0] ^= 0xff
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		require.NoError(t, err)
		written, writeErr := file.WriteAt(corrupt[:1], 0)
		syncErr := file.Sync()
		closeErr := file.Close()
		require.NoError(t, writeErr)
		require.Equal(t, 1, written)
		require.NoError(t, syncErr)
		require.NoError(t, closeErr)
		observation := f.observation(1)
		proposal := prepareFirstUse(t, store, observation, f.payload)

		floor, err := store.AcceptMaterial(
			ctx,
			ModeFirstUse,
			proposal.StateToken,
			observation,
			f.payload,
			proposal.Confirmation,
		)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonMaterialCorrupt)
		require.Zero(t, b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_events"))
		require.Zero(t, b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_material_refs"))
		require.Zero(t, b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
		damaged, err := observeAcceptedMaterialPayloadFile(path, len(f.payload))
		require.NoError(t, err)
		require.True(t, damaged.Exists)
		assert.Equal(t, corrupt, damaged.Bytes)
	})
}

func TestNeverSubmittedAttemptCanBeAbandonedWithoutRepositoryView(t *testing.T) {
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
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, empty, review, proposal.Confirmation)
	require.NoError(t, err)
	abandon, err := store.PrepareAbandon(ctx, attempt.ID, nil)
	require.NoError(t, err)
	retired, err := store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, nil, abandon.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
	assert.Equal(t, OutcomeNotSubmitted, retired.Outcome)
	active, present, err := store.ActiveAttempt(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Attempt{}, active)
	var refs int
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs").Scan(&refs))
	assert.Equal(t, 0, refs)
}

func TestSubmittedAbsenceViewCannotAuthorizeAbandonment(t *testing.T) {
	for _, caseValue := range []struct {
		name           string
		observedAbsent bool
		genesis        bool
	}{
		{name: "submitted-unresolved-empty-view", genesis: true},
		{name: "observed-absent-old-predecessor-view", observedAbsent: true},
	} {
		t.Run(caseValue.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			if !caseValue.genesis {
				f.appendRecord(t, 1)
			}
			store, directory := newStore(t, f)
			t.Cleanup(func() { _ = store.Close() })
			var candidate CandidateInput
			var absenceView SuppliedRepositoryView
			var currentView SuppliedRepositoryView
			review := attemptReview()
			var attempt Attempt
			if caseValue.genesis {
				candidate = attemptCandidate(f, 0)
				absenceView = attemptView(f, f.observation(1), true)
				attempt = createAndSubmitGenesis(t, store, f, absenceView, candidate, review)
				currentView = attemptView(f, f.observation(1), false)
			} else {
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
				candidate = attemptCandidate(f, 1)
				absenceView = attemptView(f, floorObservation, false)
				attempt = createAndSubmitSuccessor(t, store, f, candidate, absenceView, review)
				currentView = attemptView(f, f.observation(2), false)
			}
			loaded, err := store.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, OutcomeUnresolved, loaded.Outcome)
			if caseValue.observedAbsent {
				resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, absenceView)
				require.NoError(t, err)
				assert.Equal(t, OutcomeAbsentUnresolved, resolution.Outcome)
			}
			before := readAttemptLogicalRows(t, store)
			payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
			beforePayload, err := os.ReadFile(payloadPath)
			require.NoError(t, err)

			proposal, err := store.PrepareAbandon(ctx, attempt.ID, &absenceView)
			requireErrorMetadata(t, err, ErrContinuity, StageAbandon, ReasonSubmittedUnknown)
			assert.Equal(t, AbandonProposal{}, proposal)
			assert.Equal(t, before, readAttemptLogicalRows(t, store))
			currentProposal, err := store.PrepareAbandon(ctx, attempt.ID, &currentView)
			require.NoError(t, err)
			retired, err := store.AbandonAttempt(
				ctx,
				attempt.ID,
				currentProposal.StateToken,
				&absenceView,
				currentProposal.Confirmation,
			)
			requireErrorMetadata(t, err, ErrContinuity, StageAbandon, ReasonSubmittedUnknown)
			assert.Equal(t, Attempt{}, retired)
			assert.Equal(t, before, readAttemptLogicalRows(t, store))
			afterPayload, err := os.ReadFile(payloadPath)
			require.NoError(t, err)
			assert.Equal(t, beforePayload, afterPayload)

			retired, err = store.AbandonAttempt(
				ctx,
				attempt.ID,
				currentProposal.StateToken,
				&currentView,
				currentProposal.Confirmation,
			)
			require.NoError(t, err)
			assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
			assert.Equal(t, OutcomeCurrent, retired.Outcome)
			assertOutcomeRetirementProofs(t, store, attempt.ID, OutcomeCurrent)
			require.NoError(t, store.Close())
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			loaded, err = reopened.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, AttemptRetiredAbandoned, loaded.Lifecycle)
			assert.Equal(t, OutcomeCurrent, loaded.Outcome)
			assertOutcomeRetirementProofs(t, reopened, attempt.ID, OutcomeCurrent)
		})
	}
}

func TestPublicationAttemptAbsentAfterSubmissionCannotRetryOrAbandon(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	defer store.Close()
	candidate := attemptCandidate(f, 0)
	empty := attemptView(f, f.observation(1), true)
	review := attemptReview()
	attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
	mayHaveSubmitted, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	_, err = store.RecordObservation(ctx, f.observation(1))
	require.NoError(t, err)
	resolution, err := store.ResolveAttempt(ctx, attempt.ID, mayHaveSubmitted.StateDigest, empty)
	require.NoError(t, err)
	assert.Equal(t, OutcomeAbsentUnresolved, resolution.Outcome)
	_, err = store.PrepareAbandon(ctx, attempt.ID, nil)
	requireErrorMetadata(t, err, ErrContinuity, StageAbandon, ReasonSubmittedUnknown)
	_, err = store.PrepareDispatch(ctx, attempt.ID, DispatchSubmission, empty, review)
	requireErrorMetadata(t, err, ErrConsent, StageDispatch, ReasonTransition)

	current := attemptView(f, f.observation(1), false)
	unresolved, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	resolution, err = store.ResolveAttempt(ctx, attempt.ID, unresolved.StateDigest, current)
	require.NoError(t, err)
	assert.Equal(t, OutcomeCurrent, resolution.Outcome)
	abandon, err := store.PrepareAbandon(ctx, attempt.ID, &current)
	require.NoError(t, err)
	retired, err := store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, &current, abandon.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
	assert.Equal(t, OutcomeCurrent, retired.Outcome)
}

func TestMissingCorruptAndUnsafeCandidateDoNotBlockOutcomeInspection(t *testing.T) {
	for _, damage := range []string{"missing", "corrupt", "symlink"} {
		t.Run(damage, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, directory := newStore(t, f)
			candidate := attemptCandidate(f, 0)
			empty := attemptView(f, f.observation(1), true)
			review := attemptReview()
			attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
			require.NoError(t, store.Close())
			path := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
			switch damage {
			case "missing":
				require.NoError(t, os.Remove(path))
			case "corrupt":
				corrupt := bytes.Clone(acceptedPayload(candidate))
				corrupt[len(corrupt)/2] ^= 0x01
				require.NoError(t, os.WriteFile(path, corrupt, 0o600))
			case "symlink":
				sentinel := filepath.Join(directory, "sentinel")
				require.NoError(t, os.WriteFile(sentinel, []byte("unchanged sentinel"), 0o600))
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Symlink(sentinel, path))
			}
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			loaded, err := reopened.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, AttemptMayHaveSubmitted, loaded.Lifecycle)
			_, err = reopened.ReadCandidate(ctx, attempt.ID)
			switch damage {
			case "missing":
				requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateMissing)
			case "corrupt":
				requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateCorrupt)
			case "symlink":
				requireErrorMetadata(t, err, ErrStorage, StageCustody, ReasonCandidateUnsafe)
				sentinelBytes, readErr := os.ReadFile(filepath.Join(directory, "sentinel"))
				require.NoError(t, readErr)
				assert.Equal(t, []byte("unchanged sentinel"), sentinelBytes)
			}
			current := attemptView(f, f.observation(1), false)
			resolution, err := reopened.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, current)
			require.NoError(t, err)
			assert.Equal(t, OutcomeCurrent, resolution.Outcome)
			_, err = reopened.FinalizeAttempt(ctx, attempt.ID, resolution.Attempt.StateDigest, current)
			require.Error(t, err)
			abandon, err := reopened.PrepareAbandon(ctx, attempt.ID, &current)
			require.NoError(t, err)
			retired, err := reopened.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, &current, abandon.Confirmation)
			require.NoError(t, err)
			assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
			floor, present, err := reopened.Load(ctx)
			require.NoError(t, err)
			assert.False(t, present)
			assert.Equal(t, Floor{}, floor)
		})
	}
}

func TestTerminalAttemptEvidenceSurvivesReopenAndRejectsContradiction(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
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
	assert.Equal(t, OutcomeCurrent, resolution.Outcome)
	require.NoError(t, store.Close())

	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	loaded, err = reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, OutcomeCurrent, loaded.Outcome)
	supersededView := attemptView(f, f.observation(2), false)
	resolution, err = reopened.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, supersededView)
	require.NoError(t, err)
	assert.Equal(t, OutcomeSuperseded, resolution.Outcome)
	require.NoError(t, reopened.Close())

	finalReopen, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer finalReopen.Close()
	loaded, err = finalReopen.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, OutcomeSuperseded, loaded.Outcome)
	beforeDigest := loaded.StateDigest
	_, err = finalReopen.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, empty)
	requireErrorMetadata(t, err, ErrContinuity, StageResolve, ReasonCorrupt)
	after, err := finalReopen.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, OutcomeSuperseded, after.Outcome)
	assert.Equal(t, beforeDigest, after.StateDigest)
}

func TestDirectTerminalAbandonmentPersistsOutcomeAndRetirementAcrossReopen(t *testing.T) {
	scenarios := []struct {
		name        string
		resolve     AttemptOutcome
		final       AttemptOutcome
		view        func(*testing.T, fixture) SuppliedRepositoryView
		resolveView func(*testing.T, fixture) SuppliedRepositoryView
	}{
		{
			"unresolved-to-current",
			"",
			OutcomeCurrent,
			func(_ *testing.T, f fixture) SuppliedRepositoryView { return attemptView(f, f.observation(1), false) },
			nil,
		},
		{"unresolved-to-lost-fence", "", OutcomeLostFence, competingGenesisView, nil},
		{
			"unresolved-to-superseded",
			"",
			OutcomeSuperseded,
			func(_ *testing.T, f fixture) SuppliedRepositoryView { return attemptView(f, f.observation(2), false) },
			nil,
		},
		{
			"absent-to-current",
			OutcomeAbsentUnresolved,
			OutcomeCurrent,
			func(_ *testing.T, f fixture) SuppliedRepositoryView { return attemptView(f, f.observation(1), false) },
			func(_ *testing.T, f fixture) SuppliedRepositoryView { return attemptView(f, f.observation(1), true) },
		},
		{
			"absent-to-lost-fence",
			OutcomeAbsentUnresolved,
			OutcomeLostFence,
			competingGenesisView,
			func(_ *testing.T, f fixture) SuppliedRepositoryView { return attemptView(f, f.observation(1), true) },
		},
		{
			"current-to-superseded",
			OutcomeCurrent,
			OutcomeSuperseded,
			func(_ *testing.T, f fixture) SuppliedRepositoryView { return attemptView(f, f.observation(2), false) },
			func(_ *testing.T, f fixture) SuppliedRepositoryView { return attemptView(f, f.observation(1), false) },
		},
	}
	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			if scenario.final == OutcomeSuperseded {
				f.appendRecord(t, 1)
			}
			store, directory := newStore(t, f)
			candidate := attemptCandidate(f, 0)
			empty := attemptView(f, f.observation(1), true)
			review := attemptReview()
			attempt := createAndSubmitGenesis(t, store, f, empty, candidate, review)
			if scenario.resolve != "" {
				initialView := scenario.resolveView(t, f)
				loaded, err := store.LoadAttempt(ctx, attempt.ID)
				require.NoError(t, err)
				resolution, err := store.ResolveAttempt(ctx, attempt.ID, loaded.StateDigest, initialView)
				require.NoError(t, err)
				assert.Equal(t, scenario.resolve, resolution.Outcome)
			}
			view := scenario.view(t, f)
			abandon, err := store.PrepareAbandon(ctx, attempt.ID, &view)
			require.NoError(t, err)
			retired, err := store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, &view, abandon.Confirmation)
			require.NoError(t, err)
			assert.Equal(t, AttemptRetiredAbandoned, retired.Lifecycle)
			assert.Equal(t, scenario.final, retired.Outcome)
			assertOutcomeRetirementProofs(t, store, attempt.ID, scenario.final)
			var firstConflict FirstConflictEvidence
			if scenario.final == OutcomeLostFence {
				var conflictPresent bool
				firstConflict, conflictPresent, err = store.ReadFirstConflict(ctx, attempt.ID)
				require.NoError(t, err)
				require.True(t, conflictPresent)
				assert.Equal(t, view.Head, firstConflict.Head)
				assert.Equal(t, view.Snapshots[0].Raw, firstConflict.HeadRecord)
			}
			active, present, err := store.ActiveAttempt(ctx)
			require.NoError(t, err)
			assert.False(t, present)
			assert.Equal(t, Attempt{}, active)
			var attemptRefs, reservations int
			require.NoError(
				t,
				store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", attempt.ID[:]).
					Scan(&attemptRefs),
			)
			require.NoError(
				t,
				store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_reservations WHERE attempt_id=?", attempt.ID[:]).
					Scan(&reservations),
			)
			assert.Equal(t, 0, attemptRefs)
			assert.Equal(t, 0, reservations)
			payloadPath := filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
			beforePayload, err := os.ReadFile(payloadPath)
			require.NoError(t, err)
			assert.Equal(t, acceptedPayload(candidate), beforePayload)
			require.NoError(t, store.Close())
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			loaded, err := reopened.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, AttemptRetiredAbandoned, loaded.Lifecycle)
			assert.Equal(t, scenario.final, loaded.Outcome)
			assertOutcomeRetirementProofs(t, reopened, attempt.ID, scenario.final)
			if scenario.final == OutcomeLostFence {
				storedConflict, conflictPresent, err := reopened.ReadFirstConflict(ctx, attempt.ID)
				require.NoError(t, err)
				require.True(t, conflictPresent)
				assert.Equal(t, firstConflict.ID, storedConflict.ID)
				assert.Equal(t, firstConflict.Evidence, storedConflict.Evidence)
				assert.Equal(t, firstConflict.Head, storedConflict.Head)
				assert.Equal(t, firstConflict.HeadRecord, storedConflict.HeadRecord)
			}
			payloadPath = filepath.Join(directory, payloadDirectoryName, payloadBasename(acceptedPayload(candidate)))
			payloadBytes, readErr := os.ReadFile(payloadPath)
			require.NoError(t, readErr)
			assert.Equal(t, acceptedPayload(candidate), payloadBytes)
			page, err := reopened.AttemptHistory(ctx, [16]byte{}, 10)
			require.NoError(t, err)
			require.Len(t, page.Attempts, 1)
			assert.Equal(t, scenario.final, page.Attempts[0].Outcome)
		})
	}
}

func competingGenesisView(t *testing.T, f fixture) SuppliedRepositoryView {
	t.Helper()
	candidate := attemptCandidate(f, 0)
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	require.NoError(t, err)
	record.Vault[0] ^= 0x20
	record.PublicationID[0] = 0x42
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	cid, err := publication.RecordCID(raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          record.Vault,
			PublicationSeq: 0,
			SnapshotCID:    cid,
		},
	)
	require.NoError(t, err)
	context := f.observation(1).SuppliedContext
	return SuppliedRepositoryView{
		Origin:          f.binding,
		Scope:           ViewScopeWholeRepository,
		SuppliedContext: context,
		Head:            head,
		Snapshots:       []SnapshotBlock{{Key: f.blocks[0].Key, Raw: raw}},
	}
}

func assertOutcomeRetirementProofs(t *testing.T, store *Store, id [16]byte, outcome AttemptOutcome) {
	t.Helper()
	rows, err := store.db.QueryContext(
		context.Background(),
		"SELECT role,body FROM attempt_evidence WHERE attempt_id=? ORDER BY role",
		id[:],
	)
	require.NoError(t, err)
	defer rows.Close()
	proofs := make(map[string]attemptEvidenceWire)
	for rows.Next() {
		var role string
		var body []byte
		require.NoError(t, rows.Scan(&role, &body))
		if role == "first-conflict" {
			continue
		}
		var wire attemptEvidenceWire
		require.NoError(t, strictJSON(body, &wire))
		proofs[role] = wire
	}
	require.NoError(t, rows.Err())
	require.Contains(t, proofs, "outcome")
	require.Contains(t, proofs, "retirement")
	assert.Equal(t, string(outcome), proofs["outcome"].Outcome)
	assert.Equal(t, string(outcome), proofs["retirement"].Outcome)
}

func createAndSubmitGenesis(
	t *testing.T,
	store *Store,
	_ fixture,
	empty SuppliedRepositoryView,
	candidate CandidateInput,
	review LocalReviewContext,
) Attempt {
	t.Helper()
	ctx := context.Background()
	proposal, err := store.PrepareAttempt(ctx, candidate, empty, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, empty, review, proposal.Confirmation)
	require.NoError(t, err)
	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, empty, review)
	require.NoError(t, err)
	_, err = store.BeginUpload(ctx, attempt.ID, uploadProposal.StateToken, empty, review, uploadProposal.Confirmation)
	require.NoError(t, err)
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
	return attempt
}

func incomingCapacityAppendDistinctRecord(t *testing.T, f *fixture, sequence uint64, content []byte) []byte {
	t.Helper()
	require.Equal(t, uint64(len(f.blocks)), sequence)
	var parent []byte
	if sequence > 0 {
		cid, err := publication.RecordCID(f.blocks[sequence-1].Raw)
		require.NoError(t, err)
		parent = cid
	}
	payload := packFixtureContent(t, f.payload, content)
	blobCID, err := publication.RawPayloadCID(payload)
	require.NoError(t, err)
	record := publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          f.binding.Vault,
		PublicationSeq: sequence,
		Parent:         parent,
		Segments: []publication.SnapshotSegment{
			{Target: fixturePackedTarget(), Form: publication.SegmentFormPacked, Blob: publication.BlobReference{
				CID:      blobCID,
				Size:     uint64(len(payload)),
				MIMEType: publication.SnapshotBlobMIMEType,
			}},
		},
	}
	binary.BigEndian.PutUint64(record.PublicationID[8:], sequence+1)
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	key, err := publication.SequenceKey(sequence)
	require.NoError(t, err)
	f.blocks = append(f.blocks, SnapshotBlock{Key: key, Raw: raw})
	return payload
}

func TestAcceptMaterialObjectCapacityAdmitsExactBoundary(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	payloadA := incomingCapacityAppendDistinctRecord(t, &f, 0, []byte("synthetic object boundary payload alpha"))
	payloadB := incomingCapacityAppendDistinctRecord(t, &f, 1, []byte("synthetic object boundary payload beta"))
	require.NotEqual(t, payloadA, payloadB)
	nameA := payloadBasename(payloadA)
	nameB := payloadBasename(payloadB)
	require.NotEqual(t, nameA, nameB)
	sizeA := uint64(len(payloadA))
	sizeB := uint64(len(payloadB))
	require.Positive(t, sizeA)
	require.Positive(t, sizeB)

	attemptLimits := DefaultAttemptLimits()
	attemptLimits.ManagedObjects = 2
	require.Equal(t, uint32(2), attemptLimits.ManagedObjects)
	require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeA+sizeB)
	store, directory := openAttemptStoreWithAttemptLimits(t, f, DefaultLimits(), attemptLimits)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	payloadDirectory := filepath.Join(directory, payloadDirectoryName)

	firstObservation := f.observation(1)
	firstProposal := prepareFirstUse(t, store, firstObservation, payloadA)
	first, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		firstProposal.StateToken,
		firstObservation,
		payloadA,
		firstProposal.Confirmation,
	)
	require.NoError(t, err)
	require.Equal(t, uint64(1), first.Revision)
	inventory, total, err := store.inventoryPayloads()
	require.NoError(t, err)
	assert.Equal(t, map[string]uint64{nameA: sizeA}, inventory)
	assert.Equal(t, sizeA, total)

	advanceObservation := f.observation(2)
	advanceProposal, err := store.Prepare(ctx, ModeAdvance, advanceObservation, payloadB)
	require.NoError(t, err)
	require.Equal(t, "joined", advanceProposal.Stop)
	second, err := store.AcceptMaterial(
		ctx,
		ModeAdvance,
		advanceProposal.StateToken,
		advanceObservation,
		payloadB,
		[32]byte{},
	)
	require.NoError(t, err)
	assert.Equal(t, first.Revision+1, second.Revision)
	assert.Equal(t, first.Generation, second.Generation)

	inventory, total, err = store.inventoryPayloads()
	require.NoError(t, err)
	assert.Equal(t, attemptLimits.ManagedObjects, uint32(len(inventory)))
	assert.Equal(t, map[string]uint64{nameA: sizeA, nameB: sizeB}, inventory)
	assert.Equal(t, sizeA+sizeB, total)

	names := readAcceptedMaterialCapacityDirectoryNames(t, payloadDirectory, attemptLimits.ManagedObjects)
	wantNames := []string{nameA, nameB}
	sort.Strings(wantNames)
	assert.Equal(t, wantNames, names)
	for _, payload := range [][]byte{payloadA, payloadB} {
		file, err := observeAcceptedMaterialPayloadFile(
			filepath.Join(payloadDirectory, payloadBasename(payload)),
			len(payload),
		)
		require.NoError(t, err)
		require.True(t, file.Exists)
		assert.Equal(t, payload, file.Bytes)
		assert.Equal(t, uint32(unix.S_IFREG|0o600), file.Mode&uint32(unix.S_IFMT|0o777))
		assert.Equal(t, uint32(os.Geteuid()), file.UID)
		assert.Equal(t, uint64(1), file.Nlink)
	}

	assert.Equal(t, int64(len(inventory)), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
	assert.Equal(t, int64(total), b8Count(t, ctx, store.db, "SELECT COALESCE(SUM(size),0) FROM payload_objects"))
	for name, size := range inventory {
		assert.Equal(
			t,
			int64(size),
			b8Count(t, ctx, store.db, "SELECT size FROM payload_objects WHERE basename=?", name),
		)
	}

	references := b8IncomingRows(t, ctx, store.db)
	require.Len(t, references, 2)
	assert.Equal(t, []any{int64(first.Revision), first.RecordCID, testBlobCID(first)}, references[0])
	assert.Equal(t, []any{int64(second.Revision), second.RecordCID, testBlobCID(second)}, references[1])
	assert.NotEqual(t, references[0][2], references[1][2])
	require.Equal(t, int64(2), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_events"))

	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, second, loaded)
}

func TestAcceptMaterialObjectCapacityRefusalPreservesState(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	payloadA := incomingCapacityAppendDistinctRecord(t, &f, 0, []byte("synthetic object refusal payload alpha"))
	payloadB := incomingCapacityAppendDistinctRecord(t, &f, 1, []byte("synthetic object refusal payload beta"))
	require.NotEqual(t, payloadA, payloadB)
	nameA := payloadBasename(payloadA)
	nameB := payloadBasename(payloadB)
	require.NotEqual(t, nameA, nameB)
	sizeA := uint64(len(payloadA))
	sizeB := uint64(len(payloadB))
	require.Positive(t, sizeA)
	require.Positive(t, sizeB)

	attemptLimits := DefaultAttemptLimits()
	attemptLimits.ManagedObjects = 1
	require.Equal(t, uint32(1), attemptLimits.ManagedObjects)
	require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeA)
	require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeB)
	require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeA+sizeB)
	store, directory := openAttemptStoreWithAttemptLimits(t, f, DefaultLimits(), attemptLimits)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	payloadDirectory := filepath.Join(directory, payloadDirectoryName)
	payloadPathA := filepath.Join(payloadDirectory, nameA)

	firstObservation := f.observation(1)
	firstProposal := prepareFirstUse(t, store, firstObservation, payloadA)
	first, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		firstProposal.StateToken,
		firstObservation,
		payloadA,
		firstProposal.Confirmation,
	)
	require.NoError(t, err)
	require.Equal(t, uint64(1), first.Revision)

	beforeFile, err := observeAcceptedMaterialPayloadFile(payloadPathA, len(payloadA))
	require.NoError(t, err)
	require.True(t, beforeFile.Exists)
	require.Equal(t, payloadA, beforeFile.Bytes)
	beforeRows := readLogicalRows(t, store.db)
	beforeReferences := b8IncomingRows(t, ctx, store.db)
	require.Len(t, beforeReferences, 1)
	beforeInventory, beforeTotal, err := store.inventoryPayloads()
	require.NoError(t, err)
	require.Equal(t, map[string]uint64{nameA: sizeA}, beforeInventory)
	require.Equal(t, sizeA, beforeTotal)
	beforeLoaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, first, beforeLoaded)

	advanceObservation := f.observation(2)
	require.NotEqual(t, firstObservation.Head, advanceObservation.Head)
	advanceProposal, err := store.Prepare(ctx, ModeAdvance, advanceObservation, payloadB)
	require.NoError(t, err)
	require.Equal(t, "joined", advanceProposal.Stop)
	floor, err := store.AcceptMaterial(
		ctx,
		ModeAdvance,
		advanceProposal.StateToken,
		advanceObservation,
		payloadB,
		[32]byte{},
	)
	assert.Equal(t, Floor{}, floor)
	requireErrorMetadata(t, err, ErrLimit, StageAcceptMaterial, ReasonCapacity)

	afterFile, err := observeAcceptedMaterialPayloadFile(payloadPathA, len(payloadA))
	require.NoError(t, err)
	assert.Equal(t, beforeFile, afterFile)
	absentB, err := observeAcceptedMaterialPayloadFile(filepath.Join(payloadDirectory, nameB), len(payloadB))
	require.NoError(t, err)
	assert.False(t, absentB.Exists)
	assert.Equal(
		t,
		[]string{nameA},
		readAcceptedMaterialCapacityDirectoryNames(t, payloadDirectory, attemptLimits.ManagedObjects),
	)

	assert.Equal(t, beforeRows, readLogicalRows(t, store.db))
	assert.Equal(t, beforeReferences, b8IncomingRows(t, ctx, store.db))
	require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_records"))
	require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_events"))
	require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_material_refs"))
	require.Zero(t, b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects WHERE basename=?", nameB))
	require.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
	require.Equal(t, int64(sizeA), b8Count(t, ctx, store.db, "SELECT COALESCE(SUM(size),0) FROM payload_objects"))
	require.Equal(
		t,
		int64(sizeA),
		b8Count(t, ctx, store.db, "SELECT size FROM payload_objects WHERE basename=?", nameA),
	)
	afterInventory, afterTotal, err := store.inventoryPayloads()
	require.NoError(t, err)
	assert.Equal(t, beforeInventory, afterInventory)
	assert.Equal(t, beforeTotal, afterTotal)

	afterLoaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, first, afterLoaded)
}

func TestAcceptMaterialAggregateByteCapacityBoundary(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	payloadA := incomingCapacityAppendDistinctRecord(t, &f, 0, []byte("synthetic aggregate boundary payload alpha"))
	payloadB := incomingCapacityAppendDistinctRecord(t, &f, 1, []byte("synthetic aggregate boundary payload beta"))
	require.NotEqual(t, payloadA, payloadB)
	nameA := payloadBasename(payloadA)
	nameB := payloadBasename(payloadB)
	require.NotEqual(t, nameA, nameB)
	sizeA := uint64(len(payloadA))
	sizeB := uint64(len(payloadB))
	require.Positive(t, sizeA)
	require.Positive(t, sizeB)
	aggregateBytes := sizeA + sizeB
	require.Greater(t, aggregateBytes, sizeA)
	require.Greater(t, aggregateBytes, sizeB)
	require.LessOrEqual(t, aggregateBytes, DefaultAttemptLimits().CustodyBytes)

	t.Run("aggregate equal to bound admitted", func(t *testing.T) {
		attemptLimits := DefaultAttemptLimits()
		attemptLimits.CustodyBytes = aggregateBytes
		require.Greater(t, attemptLimits.ManagedObjects, uint32(2))
		require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeA)
		require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeB)
		store, directory := openAttemptStoreWithAttemptLimits(t, f, DefaultLimits(), attemptLimits)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		payloadDirectory := filepath.Join(directory, payloadDirectoryName)

		firstObservation := f.observation(1)
		firstProposal := prepareFirstUse(t, store, firstObservation, payloadA)
		first, err := store.AcceptMaterial(
			ctx,
			ModeFirstUse,
			firstProposal.StateToken,
			firstObservation,
			payloadA,
			firstProposal.Confirmation,
		)
		require.NoError(t, err)
		inventory, total, err := store.inventoryPayloads()
		require.NoError(t, err)
		assert.Equal(t, map[string]uint64{nameA: sizeA}, inventory)
		assert.Equal(t, sizeA, total)

		advanceObservation := f.observation(2)
		advanceProposal, err := store.Prepare(ctx, ModeAdvance, advanceObservation, payloadB)
		require.NoError(t, err)
		require.Equal(t, "joined", advanceProposal.Stop)
		second, err := store.AcceptMaterial(
			ctx,
			ModeAdvance,
			advanceProposal.StateToken,
			advanceObservation,
			payloadB,
			[32]byte{},
		)
		require.NoError(t, err)
		assert.Equal(t, first.Revision+1, second.Revision)
		assert.Equal(t, first.Generation, second.Generation)

		inventory, total, err = store.inventoryPayloads()
		require.NoError(t, err)
		assert.Equal(t, map[string]uint64{nameA: sizeA, nameB: sizeB}, inventory)
		assert.Equal(t, attemptLimits.CustodyBytes, total)
		assert.Equal(t, aggregateBytes, total)
		assert.Equal(t, int64(len(inventory)), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
		assert.Equal(t, int64(total), b8Count(t, ctx, store.db, "SELECT COALESCE(SUM(size),0) FROM payload_objects"))
		for name, size := range inventory {
			assert.Equal(
				t,
				int64(size),
				b8Count(t, ctx, store.db, "SELECT size FROM payload_objects WHERE basename=?", name),
			)
		}

		names := readAcceptedMaterialCapacityDirectoryNames(t, payloadDirectory, attemptLimits.ManagedObjects)
		wantNames := []string{nameA, nameB}
		sort.Strings(wantNames)
		assert.Equal(t, wantNames, names)
		references := b8IncomingRows(t, ctx, store.db)
		require.Len(t, references, 2)
		assert.Equal(t, []any{int64(first.Revision), first.RecordCID, testBlobCID(first)}, references[0])
		assert.Equal(t, []any{int64(second.Revision), second.RecordCID, testBlobCID(second)}, references[1])

		loaded, present, err := store.Load(ctx)
		require.NoError(t, err)
		require.True(t, present)
		assert.Equal(t, second, loaded)
	})

	t.Run("aggregate one byte over refused", func(t *testing.T) {
		attemptLimits := DefaultAttemptLimits()
		attemptLimits.CustodyBytes = aggregateBytes - 1
		require.Equal(t, sizeA+sizeB-1, attemptLimits.CustodyBytes)
		require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeA)
		require.GreaterOrEqual(t, attemptLimits.CustodyBytes, sizeB)
		require.Greater(t, attemptLimits.ManagedObjects, uint32(2))
		store, directory := openAttemptStoreWithAttemptLimits(t, f, DefaultLimits(), attemptLimits)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		payloadDirectory := filepath.Join(directory, payloadDirectoryName)

		firstObservation := f.observation(1)
		firstProposal := prepareFirstUse(t, store, firstObservation, payloadA)
		first, err := store.AcceptMaterial(
			ctx,
			ModeFirstUse,
			firstProposal.StateToken,
			firstObservation,
			payloadA,
			firstProposal.Confirmation,
		)
		require.NoError(t, err)
		require.Equal(t, uint64(1), first.Revision)
		inventory, total, err := store.inventoryPayloads()
		require.NoError(t, err)
		assert.Equal(t, map[string]uint64{nameA: sizeA}, inventory)
		assert.Equal(t, sizeA, total)

		advanceObservation := f.observation(2)
		advanceProposal, err := store.Prepare(ctx, ModeAdvance, advanceObservation, payloadB)
		require.NoError(t, err)
		require.Equal(t, "joined", advanceProposal.Stop)
		floor, err := store.AcceptMaterial(
			ctx,
			ModeAdvance,
			advanceProposal.StateToken,
			advanceObservation,
			payloadB,
			[32]byte{},
		)
		assert.Equal(t, Floor{}, floor)
		requireErrorMetadata(t, err, ErrLimit, StageAcceptMaterial, ReasonCapacity)

		afterInventory, afterTotal, err := store.inventoryPayloads()
		require.NoError(t, err)
		assert.Equal(t, map[string]uint64{nameA: sizeA}, afterInventory)
		assert.Equal(t, sizeA, afterTotal)
		assert.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
		assert.Equal(t, int64(sizeA), b8Count(t, ctx, store.db, "SELECT COALESCE(SUM(size),0) FROM payload_objects"))
		assert.Zero(t, b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects WHERE basename=?", nameB))
		assert.Equal(
			t,
			[]string{nameA},
			readAcceptedMaterialCapacityDirectoryNames(t, payloadDirectory, attemptLimits.ManagedObjects),
		)
		absentB, err := observeAcceptedMaterialPayloadFile(filepath.Join(payloadDirectory, nameB), len(payloadB))
		require.NoError(t, err)
		assert.False(t, absentB.Exists)
		references := b8IncomingRows(t, ctx, store.db)
		require.Len(t, references, 1)
		assert.Equal(t, []any{int64(first.Revision), first.RecordCID, testBlobCID(first)}, references[0])
		assert.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_records"))
		assert.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_events"))

		loaded, present, err := store.Load(ctx)
		require.NoError(t, err)
		require.True(t, present)
		assert.Equal(t, first, loaded)
	})
}

func TestAcceptMaterialCataloguedReuseNotChargedTwice(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	for sequence := range uint64(3) {
		f.appendRecord(t, sequence)
	}
	require.Len(t, f.blocks, 3)
	payload := f.payload
	name := payloadBasename(payload)
	size := uint64(len(payload))
	require.Positive(t, size)

	attemptLimits := DefaultAttemptLimits()
	attemptLimits.ManagedObjects = 1
	attemptLimits.CustodyBytes = size
	require.Equal(t, uint32(1), attemptLimits.ManagedObjects)
	require.Equal(t, size, attemptLimits.CustodyBytes)
	store, directory := openAttemptStoreWithAttemptLimits(t, f, DefaultLimits(), attemptLimits)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	payloadDirectory := filepath.Join(directory, payloadDirectoryName)

	firstObservation := f.observation(1)
	firstProposal := prepareFirstUse(t, store, firstObservation, payload)
	first, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		firstProposal.StateToken,
		firstObservation,
		payload,
		firstProposal.Confirmation,
	)
	require.NoError(t, err)
	require.Equal(t, uint64(1), first.Revision)
	previous := first
	middle := first
	for sequence := 1; sequence < 3; sequence++ {
		advanceObservation := f.observation(sequence + 1)
		advanceProposal, err := store.Prepare(ctx, ModeAdvance, advanceObservation, payload)
		require.NoError(t, err)
		require.Equal(t, "joined", advanceProposal.Stop)
		floor, err := store.AcceptMaterial(
			ctx,
			ModeAdvance,
			advanceProposal.StateToken,
			advanceObservation,
			payload,
			[32]byte{},
		)
		require.NoError(t, err)
		assert.Equal(t, previous.Revision+1, floor.Revision)
		assert.Equal(t, previous.Generation, floor.Generation)
		middle = previous
		previous = floor
	}

	inventory, total, err := store.inventoryPayloads()
	require.NoError(t, err)
	assert.Equal(t, attemptLimits.ManagedObjects, uint32(len(inventory)))
	assert.Equal(t, map[string]uint64{name: size}, inventory)
	assert.Equal(t, size, total)
	assert.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
	assert.Equal(t, int64(size), b8Count(t, ctx, store.db, "SELECT COALESCE(SUM(size),0) FROM payload_objects"))
	assert.Equal(t, int64(size), b8Count(t, ctx, store.db, "SELECT size FROM payload_objects WHERE basename=?", name))
	assert.Equal(
		t,
		[]string{name},
		readAcceptedMaterialCapacityDirectoryNames(t, payloadDirectory, attemptLimits.ManagedObjects),
	)
	file, err := observeAcceptedMaterialPayloadFile(filepath.Join(payloadDirectory, name), len(payload))
	require.NoError(t, err)
	require.True(t, file.Exists)
	assert.Equal(t, payload, file.Bytes)
	assert.Equal(t, int64(size), file.Size)

	references := b8IncomingRows(t, ctx, store.db)
	require.Len(t, references, 3)
	assert.Equal(t, []any{int64(first.Revision), first.RecordCID, testBlobCID(first)}, references[0])
	assert.Equal(t, []any{int64(middle.Revision), middle.RecordCID, testBlobCID(middle)}, references[1])
	assert.Equal(t, []any{int64(previous.Revision), previous.RecordCID, testBlobCID(previous)}, references[2])
	assert.Equal(t, testBlobCID(first), references[2][2])
	require.Equal(t, int64(3), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_events"))

	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, previous, loaded)
}

func TestOrdinaryAcceptRefusesExactActiveGenesisAndSuccessor(t *testing.T) {
	ctx := context.Background()
	t.Run("genesis", func(t *testing.T) {
		f := newFixture(t, BackendPublicRepo)
		f.appendRecord(t, 0)
		store, _ := newStore(t, f)
		defer store.Close()
		observation := f.observation(1)
		_, err := store.Prepare(ctx, ModeFirstUse, observation, f.payload)
		require.NoError(t, err)
		candidate := attemptCandidate(f, 0)
		view := attemptView(f, observation, true)
		review := attemptReview()
		attemptProposal, err := store.PrepareAttempt(ctx, candidate, view, review)
		require.NoError(t, err)
		_, err = store.CreateAttempt(
			ctx,
			attemptProposal.StateToken,
			candidate,
			view,
			review,
			attemptProposal.Confirmation,
		)
		require.NoError(t, err)
		position, err := store.Prepare(ctx, ModeFirstUse, observation, f.payload)
		require.NoError(t, err)
		before := readLogicalRows(t, store.db)
		floor, present, err := store.Load(ctx)
		require.NoError(t, err)
		assert.False(t, present)
		result, err := store.Accept(
			ctx,
			ModeFirstUse,
			position.StateToken,
			observation,
			f.payload,
			position.Confirmation,
		)
		requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonActiveAttempt)
		assert.Equal(t, Floor{}, result)
		after, present, err := store.Load(ctx)
		require.NoError(t, err)
		assert.False(t, present)
		assert.Equal(t, floor, after)
		assert.Equal(t, before, readLogicalRows(t, store.db))
	})

	t.Run("successor", func(t *testing.T) {
		f := newFixture(t, BackendPublicRepo)
		f.appendRecord(t, 0)
		f.appendRecord(t, 1)
		store, _ := newStore(t, f)
		defer store.Close()
		genesis := f.observation(1)
		first, err := store.Prepare(ctx, ModeFirstUse, genesis, f.payload)
		require.NoError(t, err)
		_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, genesis, f.payload, first.Confirmation)
		require.NoError(t, err)
		observation := f.observation(2)
		_, err = store.Prepare(ctx, ModeAdvance, observation, f.payload)
		require.NoError(t, err)
		candidate := attemptCandidate(f, 1)
		view := attemptView(f, genesis, false)
		review := attemptReview()
		attemptProposal, err := store.PrepareAttempt(ctx, candidate, view, review)
		require.NoError(t, err)
		_, err = store.CreateAttempt(
			ctx,
			attemptProposal.StateToken,
			candidate,
			view,
			review,
			attemptProposal.Confirmation,
		)
		require.NoError(t, err)
		position, err := store.Prepare(ctx, ModeAdvance, observation, f.payload)
		require.NoError(t, err)
		before := readLogicalRows(t, store.db)
		oldFloor, present, err := store.Load(ctx)
		require.NoError(t, err)
		require.True(t, present)
		result, err := store.Accept(ctx, ModeAdvance, position.StateToken, observation, f.payload, [32]byte{})
		requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonActiveAttempt)
		assert.Equal(t, Floor{}, result)
		after, present, err := store.Load(ctx)
		require.NoError(t, err)
		assert.True(t, present)
		assert.Equal(t, oldFloor, after)
		assert.Equal(t, before, readLogicalRows(t, store.db))
	})
}

func TestOrdinaryAcceptanceOfDifferentPositionPreservesAttemptButInvalidatesDispatch(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	for sequence := range uint64(3) {
		f.appendRecord(t, sequence)
	}
	store, _ := newStore(t, f)
	defer store.Close()
	genesis := f.observation(1)
	first, err := store.Prepare(ctx, ModeFirstUse, genesis, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, genesis, f.payload, first.Confirmation)
	require.NoError(t, err)
	candidate := attemptCandidate(f, 1)
	view := attemptView(f, genesis, false)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	remote := f.observation(3)
	advance, err := store.Prepare(ctx, ModeAdvance, remote, f.payload)
	require.NoError(t, err)
	floor, err := store.Accept(ctx, ModeAdvance, advance.StateToken, remote, f.payload, [32]byte{})
	require.NoError(t, err)
	assert.Equal(t, uint64(2), floor.Sequence)
	loaded, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Empty(t, loaded.Blocked)
	_, err = store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	requireErrorMetadata(t, err, ErrContinuity, StageDispatch, ReasonStale)
	abandon, err := store.PrepareAbandon(ctx, attempt.ID, nil)
	require.NoError(t, err)
	_, err = store.AbandonAttempt(ctx, attempt.ID, abandon.StateToken, nil, abandon.Confirmation)
	require.NoError(t, err)
}

func TestPublicationAttemptFloorReplacementBlocksAtomically(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	store, _ := newStore(t, f)
	defer store.Close()
	genesis := f.observation(1)
	first, err := store.Prepare(ctx, ModeFirstUse, genesis, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, genesis, f.payload, first.Confirmation)
	require.NoError(t, err)
	fork := forkGenesisObservation(t, f)
	staleReplacement, err := store.Prepare(ctx, ModeReplaceFloor, fork, f.payload)
	require.NoError(t, err)

	candidate := attemptCandidate(f, 1)
	view := attemptView(f, genesis, false)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	beforeStaleAccept, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	_, err = store.Accept(
		ctx,
		ModeReplaceFloor,
		staleReplacement.StateToken,
		fork,
		f.payload,
		staleReplacement.Confirmation,
	)
	requireErrorMetadata(t, err, ErrConsent, StageAccept, ReasonStale)
	afterStaleAccept, present, err := store.Load(ctx)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, beforeStaleAccept, afterStaleAccept)
	uploadProposal, err := store.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)

	replacement, err := store.Prepare(ctx, ModeReplaceFloor, fork, f.payload)
	require.NoError(t, err)
	floor, err := store.Accept(ctx, ModeReplaceFloor, replacement.StateToken, fork, f.payload, replacement.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), floor.Generation)
	blocked, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, "blocked-floor-replaced", blocked.Blocked)
	assert.Equal(t, AttemptPrepared, blocked.Lifecycle)
	material, err := store.ReadCandidate(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, acceptedPayload(candidate), acceptedPayload(material))
	_, err = store.BeginUpload(ctx, attempt.ID, uploadProposal.StateToken, view, review, uploadProposal.Confirmation)
	requireErrorMetadata(t, err, ErrContinuity, StageDispatch, ReasonFloorReplaced)

	backProposal, err := store.Prepare(ctx, ModeReplaceFloor, genesis, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeReplaceFloor, backProposal.StateToken, genesis, f.payload, backProposal.Confirmation)
	require.NoError(t, err)
	stillBlocked, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, "blocked-floor-replaced", stillBlocked.Blocked)
	assert.Equal(t, attempt.SnapshotRecordCID, stillBlocked.SnapshotRecordCID)
}

func TestPublicationAttemptFloorReplacementAbortIsAtomic(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	store, directory := newStore(t, f)
	attempt, view, review := createSuccessorAttempt(t, store, f)
	beforeFloor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	beforeAttempt, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	beforeEvents, err := queryAttemptEvents(t, store, attempt.ID)
	require.NoError(t, err)
	fork := forkGenesisObservation(t, f)
	replacement, err := store.Prepare(ctx, ModeReplaceFloor, fork, f.payload)
	require.NoError(t, err)
	_, err = store.db.ExecContext(
		ctx,
		"CREATE TEMP TRIGGER abort_attempt_block BEFORE UPDATE ON main.publication_attempts WHEN NEW.blocked='blocked-floor-replaced' BEGIN SELECT RAISE(ABORT,'private-canary-attempt-block'); END",
	)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeReplaceFloor, replacement.StateToken, fork, f.payload, replacement.Confirmation)
	require.ErrorIs(t, err, ErrStorage)
	assert.NotContains(t, err.Error(), "private-canary-attempt-block")
	afterFloor, present, loadErr := store.Load(ctx)
	require.NoError(t, loadErr)
	assert.True(t, present)
	assert.Equal(t, beforeFloor, afterFloor)
	afterAttempt, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, beforeAttempt.StateDigest, afterAttempt.StateDigest)
	assert.Empty(t, afterAttempt.Blocked)
	afterEvents, err := queryAttemptEvents(t, store, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, beforeEvents, afterEvents)
	_, err = store.db.ExecContext(ctx, "DROP TRIGGER abort_attempt_block")
	require.NoError(t, err)
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	loaded, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, beforeFloor, loaded)
	loadedAttempt, err := reopened.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Empty(t, loadedAttempt.Blocked)
	_, err = reopened.PrepareDispatch(ctx, attempt.ID, DispatchUpload, view, review)
	require.NoError(t, err)
}

func TestPublicationAttemptFloorReplacementWriteFailuresRollbackAllRows(t *testing.T) {
	triggers := []struct {
		name string
		ddl  string
	}{
		{
			"accepted-record",
			"CREATE TEMP TRIGGER fail_replace_record BEFORE INSERT ON main.accepted_records BEGIN SELECT RAISE(ABORT,'replace-record-canary'); END",
		},
		{
			"accepted-event",
			"CREATE TEMP TRIGGER fail_replace_event BEFORE INSERT ON main.accepted_events BEGIN SELECT RAISE(ABORT,'replace-event-canary'); END",
		},
		{
			"floor",
			"CREATE TEMP TRIGGER fail_replace_floor BEFORE UPDATE ON main.active_floor BEGIN SELECT RAISE(ABORT,'replace-floor-canary'); END",
		},
		{
			"revision",
			"CREATE TEMP TRIGGER fail_replace_revision BEFORE UPDATE ON main.store_meta WHEN NEW.key='revision' BEGIN SELECT RAISE(ABORT,'replace-revision-canary'); END",
		},
		{
			"block-event",
			"CREATE TEMP TRIGGER fail_replace_block_event BEFORE INSERT ON main.attempt_events WHEN NEW.kind='blocked-floor-replaced' BEGIN SELECT RAISE(ABORT,'replace-block-event-canary'); END",
		},
		{
			"attempt-state",
			"CREATE TEMP TRIGGER fail_replace_attempt BEFORE UPDATE ON main.publication_attempts WHEN NEW.blocked='blocked-floor-replaced' BEGIN SELECT RAISE(ABORT,'replace-attempt-canary'); END",
		},
		{
			"reservation",
			"CREATE TEMP TRIGGER fail_replace_reservation BEFORE UPDATE ON main.attempt_reservations BEGIN SELECT RAISE(ABORT,'replace-reservation-canary'); END",
		},
	}
	for _, fault := range triggers {
		t.Run(fault.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			f.appendRecord(t, 1)
			store, directory := newStore(t, f)
			attempt, _, _ := createSuccessorAttempt(t, store, f)
			before := readAttemptLogicalRows(t, store)
			fork := forkGenesisObservation(t, f)
			replacement, err := store.Prepare(ctx, ModeReplaceFloor, fork, f.payload)
			require.NoError(t, err)
			_, err = store.db.ExecContext(ctx, fault.ddl)
			require.NoError(t, err)
			_, err = store.Accept(
				ctx,
				ModeReplaceFloor,
				replacement.StateToken,
				fork,
				f.payload,
				replacement.Confirmation,
			)
			require.ErrorIs(t, err, ErrStorage)
			assert.NotContains(t, err.Error(), "-canary")
			assert.Equal(t, before, readAttemptLogicalRows(t, store))
			require.NoError(t, store.Close())
			reopened, err := Open(directory, f.binding)
			require.NoError(t, err)
			defer reopened.Close()
			assert.Equal(t, before, readAttemptLogicalRows(t, reopened))
			loaded, present, err := reopened.Load(ctx)
			require.NoError(t, err)
			assert.True(t, present)
			assert.Equal(t, uint64(0), loaded.Sequence)
			retained, err := reopened.LoadAttempt(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Empty(t, retained.Blocked)
			material, err := reopened.ReadCandidate(ctx, attempt.ID)
			require.NoError(t, err)
			assert.Equal(t, f.blocks[1].Raw, material.SnapshotRecord)
		})
	}
}

func TestActiveAttemptSuccessReserveDoesNotBlockFloorReplacement(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	limits := DefaultLimits()
	limits.AcceptedEventCount = 2
	store, _ := newStore(t, f, limits)
	defer store.Close()
	attempt, _, _ := createSuccessorAttempt(t, store, f)
	fork := forkGenesisObservation(t, f)
	replacement, err := store.Prepare(ctx, ModeReplaceFloor, fork, f.payload)
	require.NoError(t, err)
	floor, err := store.Accept(ctx, ModeReplaceFloor, replacement.StateToken, fork, f.payload, replacement.Confirmation)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), floor.Sequence)
	blocked, err := store.LoadAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	assert.Equal(t, "blocked-floor-replaced", blocked.Blocked)
	var acceptedEventReserve int64
	require.NoError(
		t,
		store.db.QueryRowContext(ctx, "SELECT accepted_events FROM attempt_reservations WHERE attempt_id=?", attempt.ID[:]).
			Scan(&acceptedEventReserve),
	)
	assert.Equal(t, int64(0), acceptedEventReserve)
}

func createSuccessorAttempt(
	t *testing.T,
	store *Store,
	f fixture,
) (Attempt, SuppliedRepositoryView, LocalReviewContext) {
	t.Helper()
	ctx := context.Background()
	genesis := f.observation(1)
	first, err := store.Prepare(ctx, ModeFirstUse, genesis, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, genesis, f.payload, first.Confirmation)
	require.NoError(t, err)
	candidate := attemptCandidate(f, 1)
	view := attemptView(f, genesis, false)
	review := attemptReview()
	proposal, err := store.PrepareAttempt(ctx, candidate, view, review)
	require.NoError(t, err)
	attempt, err := store.CreateAttempt(ctx, proposal.StateToken, candidate, view, review, proposal.Confirmation)
	require.NoError(t, err)
	return attempt, view, review
}

func forkGenesisObservation(t *testing.T, f fixture) Observation {
	t.Helper()
	record, err := publication.DecodeSnapshot(f.blocks[0].Raw)
	require.NoError(t, err)
	record.PublicationID[0] = 0x7f
	record.PublicationID[15] = 0x7e
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	cid, err := publication.RecordCID(raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          f.binding.Vault,
			PublicationSeq: 0,
			SnapshotCID:    cid,
		},
	)
	require.NoError(t, err)
	observation := f.observation(1)
	observation.Head = head
	observation.Snapshots = []SnapshotBlock{{Key: f.blocks[0].Key, Raw: raw}}
	return observation
}

func queryAttemptEvents(t *testing.T, store *Store, id [16]byte) ([][]any, error) {
	t.Helper()
	rows, err := store.db.QueryContext(
		context.Background(),
		"SELECT ordinal,kind,body,digest FROM attempt_events WHERE attempt_id=? ORDER BY ordinal",
		id[:],
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events [][]any
	for rows.Next() {
		var ordinal, kind, body, digest any
		if err := rows.Scan(&ordinal, &kind, &body, &digest); err != nil {
			return nil, err
		}
		events = append(events, []any{ordinal, kind, body, digest})
	}
	return events, rows.Err()
}

func fileSetTestTargets() []model.Target {
	return []model.Target{{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootXDGConfig, Path: "dotfiles", Kind: model.SelectionDirectory},
	}}
}
