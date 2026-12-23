package service

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/source/files"
)

func (transport *materialTestTransport) installSnapshotQuietly(t *testing.T, raw []byte, head bool) {
	t.Helper()
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.installSnapshotLocked(t, raw, head)
}

func (transport *materialTestTransport) setPreparedSecret(secret string) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.preparedSecret = &secret
}

func (transport *materialTestTransport) setPreparedDispatch(dispatch int) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.preparedDispatch = &dispatch
}

func (transport *materialTestTransport) setUploadMIME(mimeType string) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.uploadMIME = mimeType
}

func TestPublishMaterialBatchMatchesSubmissionMaterial(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	proposal := fixture.prepare(t)
	attempt, err := fixture.store.CreateAttempt(
		ctx,
		proposal.Proposal.StateToken,
		proposal.Candidate,
		proposal.View,
		proposal.Review,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	uploadProposal, err := fixture.store.PrepareDispatch(
		ctx,
		attempt.ID,
		publicationstate.DispatchUpload,
		proposal.View,
		proposal.Review,
	)
	require.NoError(t, err)
	_, err = fixture.store.BeginUpload(
		ctx,
		attempt.ID,
		uploadProposal.StateToken,
		proposal.View,
		proposal.Review,
		uploadProposal.Confirmation,
	)
	require.NoError(t, err)
	submissionProposal, err := fixture.store.PrepareDispatch(
		ctx,
		attempt.ID,
		publicationstate.DispatchSubmission,
		proposal.View,
		proposal.Review,
	)
	require.NoError(t, err)
	submission, err := fixture.store.BeginSubmission(
		ctx,
		attempt.ID,
		submissionProposal.StateToken,
		proposal.View,
		proposal.Review,
		submissionProposal.Confirmation,
	)
	require.NoError(t, err)

	material := materialWriteBatchFromSubmission(submission)
	assert.True(t, sameMaterialWriteBatch(proposal.Batch, material))
	assert.Nil(t, material.ExpectedPredecessor)
	for _, testCase := range materialBatchTamperCases() {
		t.Run(testCase.name, func(t *testing.T) {
			tampered := cloneMaterialWriteBatch(material)
			testCase.tamper(&tampered)
			assert.False(t, sameMaterialWriteBatch(proposal.Batch, tampered))
		})
	}
}

func TestPublishMaterialTransportEnforcesConditionalBatch(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	proposal := fixture.prepare(t)
	prepared, err := fixture.transport.PrepareWrites(ctx, proposal.Batch)
	require.NoError(t, err)

	_, err = fixture.transport.SendWrites(ctx, prepared)
	require.ErrorIs(t, err, errMaterialTestPayloadMissing)
	assert.Nil(t, fixture.transport.committedHead())

	fixture = newMaterialPublishFixture(t)
	proposal = fixture.prepare(t)
	prepared, err = fixture.transport.PrepareWrites(ctx, proposal.Batch)
	require.NoError(t, err)
	packedBlob, err := packed.Pack(fixture.snapshot)
	require.NoError(t, err)
	_, err = fixture.transport.UploadPayload(ctx, packedBlob.Payload)
	require.NoError(t, err)

	competing := materialTestCandidate(t, fixture.binding, [16]byte{0x41}, 0, nil, packedBlob.Payload)
	fixture.transport.installSnapshotQuietly(t, competing.SnapshotRecord, false)
	_, err = fixture.transport.SendWrites(ctx, prepared)
	require.ErrorIs(
		t,
		err,
		errMaterialTestCreateConflict,
		"the transport accepted a create-only snapshot that already exists",
	)
	assert.Nil(t, fixture.transport.committedHead())

	fixture = newMaterialPublishFixture(t)
	proposal = fixture.prepare(t)
	prepared, err = fixture.transport.PrepareWrites(ctx, proposal.Batch)
	require.NoError(t, err)
	packedBlob, err = packed.Pack(fixture.snapshot)
	require.NoError(t, err)
	_, err = fixture.transport.UploadPayload(ctx, packedBlob.Payload)
	require.NoError(t, err)
	head := materialTestCandidate(t, fixture.binding, [16]byte{0x42}, 0, nil, packedBlob.Payload)
	fixture.transport.installSnapshotQuietly(t, head.SnapshotRecord, true)
	_, err = fixture.transport.SendWrites(ctx, prepared)
	require.ErrorIs(t, err, errMaterialTestHeadExists, "the transport accepted a head create against an existing head")
	assert.Equal(t, head.SnapshotRecord, fixture.transport.committed(head.SnapshotKey))

	fixture = newMaterialPublishFixture(t)
	proposal = fixture.prepare(t)
	prepared, err = fixture.transport.PrepareWrites(ctx, proposal.Batch)
	require.NoError(t, err)
	packedBlob, err = packed.Pack(fixture.snapshot)
	require.NoError(t, err)
	_, err = fixture.transport.UploadPayload(ctx, packedBlob.Payload)
	require.NoError(t, err)
	fixture.transport.advanceContext()
	_, err = fixture.transport.SendWrites(ctx, prepared)
	require.ErrorIs(t, err, errMaterialTestStaleContext, "the transport accepted a batch with a stale expected context")
	assert.Nil(t, fixture.transport.committedHead())

	fixture = newMaterialPublishFixture(t)
	proposal = fixture.prepare(t)
	different := materialTestSnapshot("synthetic competing payload")
	differentPacked, err := packed.Pack(different)
	require.NoError(t, err)
	other := materialTestCandidate(t, fixture.binding, [16]byte{0x43}, 0, nil, differentPacked.Payload)
	forged := cloneMaterialWriteBatch(proposal.Batch)
	forged.SnapshotRecord = other.SnapshotRecord
	_, err = fixture.transport.PrepareWrites(ctx, forged)
	require.ErrorIs(
		t,
		err,
		errMaterialTestRecordMismatch,
		"the transport prepared record bytes that do not hash to the expected snapshot cid",
	)
	assert.Equal(t, 0, fixture.transport.sendCount())
	assert.Nil(t, fixture.transport.committedHead())
}

func materialPrepareShapeCases() []struct {
	name   string
	tamper func(*MaterialWriteBatch)
} {
	return []struct {
		name   string
		tamper func(*MaterialWriteBatch)
	}{
		{"missing-snapshot", func(batch *MaterialWriteBatch) { batch.SnapshotRecord = nil }},
		{"missing-head", func(batch *MaterialWriteBatch) { batch.HeadRecord = nil }},
		{"extra-write", func(batch *MaterialWriteBatch) { batch.HeadRecord = bytes.Clone(batch.SnapshotRecord) }},
		{"wrong-collection", func(batch *MaterialWriteBatch) { batch.SnapshotCollection = publication.HeadNSID }},
		{"wrong-head-key", func(batch *MaterialWriteBatch) { batch.HeadKey = "other" }},
	}
}

func TestPublishMaterialPrepareRefusesNonPairBatch(t *testing.T) {
	ctx := context.Background()
	for _, testCase := range materialPrepareShapeCases() {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newMaterialPublishFixture(t)
			proposal := fixture.prepare(t)
			batch := cloneMaterialWriteBatch(proposal.Batch)
			testCase.tamper(&batch)

			_, err := fixture.transport.PrepareWrites(ctx, batch)
			require.ErrorIs(t, err, errMaterialTestBatchShape)
			assert.Equal(t, 0, fixture.transport.sendCount())
			assert.Equal(t, 0, fixture.transport.applyCount())
			assert.Nil(t, fixture.transport.committedHead())
		})
	}
}

func TestPublishMaterialPrepareRefusesPolicyCheckAndPrivateBackend(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	proposal := fixture.prepare(t)
	policyBatch := cloneMaterialWriteBatch(proposal.Batch)
	policyBatch.RequiresPolicyCheck = true

	_, err := fixture.transport.PrepareWrites(ctx, policyBatch)
	require.ErrorIs(t, err, errMaterialTestPolicyCheck)
	assert.Equal(t, 0, fixture.transport.sendCount())
	assert.Equal(t, 0, fixture.transport.applyCount())

	spacesBinding := fixture.binding
	spacesBinding.Backend = publicationstate.BackendSpaces
	spacesTransport := newMaterialTestTransport(spacesBinding)
	_, err = spacesTransport.PrepareWrites(ctx, proposal.Batch)
	require.ErrorIs(t, err, errMaterialTestBackend)
	assert.Equal(t, 0, spacesTransport.sendCount())
	assert.Equal(t, 0, spacesTransport.applyCount())
}

func TestPublishMaterialRefusesUnusablePreparedWrites(t *testing.T) {
	cases := []struct {
		name      string
		configure func(*materialTestTransport)
	}{
		{"empty-secret", func(transport *materialTestTransport) { transport.setPreparedSecret("") }},
		{"dispatch-count", func(transport *materialTestTransport) { transport.setPreparedDispatch(2) }},
		{"dispatch-zero", func(transport *materialTestTransport) { transport.setPreparedDispatch(0) }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := context.Background()
			fixture := newMaterialPublishFixture(t)
			testCase.configure(fixture.transport)
			proposal := fixture.prepare(t)

			_, err := fixture.coordinator.PublishMaterial(ctx, proposal, proposal.Confirmation)
			requireMaterialRefusal(t, err, "submission", "submission_mismatch")
			assert.Equal(t, 1, fixture.transport.prepareCount())
			assert.Equal(t, 0, fixture.transport.sendCount())
			assert.Equal(t, 0, fixture.transport.applyCount())
			assert.Nil(t, fixture.transport.committedHead())
			attempt, loadErr := fixture.store.LoadAttempt(ctx, proposal.Proposal.AttemptID)
			require.NoError(t, loadErr)
			assert.Equal(t, publicationstate.AttemptUploadStarted, attempt.Lifecycle)
			assert.Equal(t, publicationstate.OutcomeNotSubmitted, attempt.Outcome)
		})
	}
}

func TestPublishMaterialRefusesPrepareFailureThroughOrchestration(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	fixture.transport.setPrepareError(errMaterialTestBatchShape)
	proposal := fixture.prepare(t)

	_, err := fixture.coordinator.PublishMaterial(ctx, proposal, proposal.Confirmation)
	requireMaterialRefusal(t, err, "batch", "batch_invalid")
	assert.Equal(t, 1, fixture.transport.prepareCount())
	assert.Equal(t, 0, fixture.transport.sendCount())
	assert.Equal(t, 0, fixture.transport.applyCount())
	assert.Nil(t, fixture.transport.committedHead())
	attempt, loadErr := fixture.store.LoadAttempt(ctx, proposal.Proposal.AttemptID)
	require.NoError(t, loadErr)
	assert.Equal(t, publicationstate.AttemptUploadStarted, attempt.Lifecycle)
	assert.Equal(t, publicationstate.OutcomeNotSubmitted, attempt.Outcome)
}

func TestPublishMaterialDispatchConsumesPreparedWrites(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	proposal := fixture.prepare(t)
	packed, err := packed.Pack(fixture.snapshot)
	require.NoError(t, err)
	_, err = fixture.transport.UploadPayload(ctx, packed.Payload)
	require.NoError(t, err)
	prepared, err := fixture.transport.PrepareWrites(ctx, proposal.Batch)
	require.NoError(t, err)
	dispatch := materialWriteDispatch{prepared: prepared}

	err = dispatch.send(ctx, fixture.transport)
	require.NoError(t, err)
	assert.Equal(t, 1, fixture.transport.sendCount())
	assert.Equal(t, 1, fixture.transport.applyCount())

	replayErr := dispatch.send(ctx, fixture.transport)
	requireMaterialRefusal(t, replayErr, "submission", "submission_mismatch")
	assert.Equal(t, 1, fixture.transport.sendCount())
	assert.Equal(t, 1, fixture.transport.applyCount())

	_, transportReplay := fixture.transport.SendWrites(ctx, prepared)
	require.ErrorIs(t, transportReplay, errMaterialTestReplayed)
	assert.Equal(t, 1, fixture.transport.sendCount())
	assert.Equal(t, 1, fixture.transport.applyCount())
}

func TestPublishMaterialPublishesSeveralPackedSegments(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	fixture.snapshot = model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{
			{
				ID: "alpha", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "alpha", Kind: model.SelectionDirectory},
			},
			{
				ID: "beta", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "beta", Kind: model.SelectionDirectory},
			},
		},
		Entries: []model.Entry{
			{
				TargetID: "alpha",
				File: &model.FileEntry{
					Path: "alpha.conf", State: model.FilePresent, Kind: model.FileRegular,
					Content: []byte("synthetic alpha payload"), Mode: 0o755,
				},
			},
			{
				TargetID: "beta",
				File: &model.FileEntry{
					Path: "beta.conf", State: model.FilePresent, Kind: model.FileRegular,
					Content: []byte("synthetic beta payload"), Mode: 0o755,
				},
			},
		},
	}

	proposal, result := fixture.publish(t)
	assert.Equal(t, publication.PayloadFormMixed, proposal.Form)
	sealed, err := publication.DecodeSnapshot(proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, sealed.Segments, 2)
	for index, segment := range sealed.Segments {
		assert.Equal(t, publication.SegmentFormPacked, segment.Form)
		assert.Equal(t, uint64(len(proposal.Candidate.Payloads[index])), segment.Blob.Size)
	}
	assert.Equal(t, publicationstate.OutcomeCurrent, result.Outcome)
	require.Len(t, result.Floor.Segments, 2)
	for _, summary := range result.Floor.Segments {
		assert.Equal(t, publicationstate.PayloadFormPacked, summary.Form)
		assert.NotEmpty(t, summary.BlobCID)
	}

	accepted, err := fixture.store.ReadAcceptedMaterial(ctx, fixture.binding, result.Floor)
	require.NoError(t, err)
	require.Len(t, accepted.Segments, 2)
	for _, segment := range accepted.Segments {
		assert.NotEmpty(t, segment.Blob)
	}

	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	position, err := publicationstate.Open(directory, fixture.binding)
	require.NoError(t, err)
	require.NoError(t, position.Close())
	observation := publicationstate.Observation{
		Origin:          fixture.binding,
		SuppliedContext: fixture.transport.context,
		Head:            fixture.transport.committedHead(),
		Snapshots: []publicationstate.SnapshotBlock{
			{Key: proposal.Batch.SnapshotKey, Raw: proposal.Batch.SnapshotRecord},
		},
	}
	staged, err := StagePublicationAccept(ctx, PublicationAcceptStageRequest{
		Directory: directory, Binding: fixture.binding, Observation: observation,
		Payloads: proposal.Candidate.Payloads, Entries: proposal.Candidate.Entries,
	})
	require.NoError(t, err)
	pulled, err := AcceptPublication(ctx, PublicationAcceptRequest{
		Directory: directory, Binding: fixture.binding, Mode: staged.Mode,
		StateToken: staged.StateToken, Confirmation: staged.Confirmation,
		Observation: observation, Payloads: proposal.Candidate.Payloads,
		Entries: proposal.Candidate.Entries,
	})
	require.NoError(t, err)
	assert.Equal(t, result.Floor.RecordCID, pulled.RecordCID)
	require.Len(t, pulled.Segments, 2)
}

func TestPublishMaterialPublishesEntriesBesideInlineSettings(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	fixture.snapshot = model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{
			{
				ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion,
			},
			{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
			},
		},
		Entries: []model.Entry{
			{
				TargetID: "desktop",
				Setting: &model.SettingEntry{
					SchemaID: "org.gnome.desktop.interface", Path: "/org/gnome/desktop/interface/",
					Key: "color-scheme", State: model.SettingPresent,
					Value: &model.VariantValue{Type: "s", Text: "'prefer-dark'"},
				},
			},
			{
				TargetID: "files",
				File: &model.FileEntry{
					Path: "init.lua", State: model.FilePresent, Kind: model.FileRegular,
					Content: []byte("synthetic entries payload"), Mode: 0o600,
				},
			},
		},
	}

	proposal, result := fixture.publish(t)
	assert.Equal(t, publication.PayloadFormMixed, proposal.Form)
	sealed, err := publication.DecodeSnapshot(proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, sealed.Segments, 2)
	assert.Equal(t, "desktop", sealed.Segments[0].Target.ID)
	assert.Equal(t, publication.SegmentFormSettings, sealed.Segments[0].Form)
	require.Len(t, sealed.Segments[0].Settings, 1)
	assert.Equal(t, "files", sealed.Segments[1].Target.ID)
	assert.Equal(t, publication.SegmentFormEntries, sealed.Segments[1].Form)
	require.Len(t, sealed.Segments[1].Entries, 1)
	assert.Equal(t, publicationstate.OutcomeCurrent, result.Outcome)

	accepted, err := fixture.store.ReadAcceptedMaterial(ctx, fixture.binding, result.Floor)
	require.NoError(t, err)
	require.Len(t, accepted.Segments, 2)
	assert.Equal(t, publicationstate.PayloadFormSettings, accepted.Segments[0].Summary.Form)
	assert.Empty(t, accepted.Segments[0].Blob)
	require.Len(t, accepted.Segments[1].Entries, 1)
	assert.Equal(t, "init.lua", accepted.Segments[1].Entries[0].Path)
	assert.Equal(t, []byte("synthetic entries payload"), accepted.Segments[1].Entries[0].Content)

	snapshot, form, err := acceptedPublicationSnapshot(accepted)
	require.NoError(t, err)
	assert.Equal(t, publication.PayloadFormMixed, form)
	require.Len(t, snapshot.Targets, 2)
	require.Len(t, snapshot.Entries, 2)
}

func TestPublishMaterialDeclaresAndVerifiesTheProviderBlobMediaType(t *testing.T) {
	ctx := context.Background()

	t.Run("declares-the-packed-payload-media-type", func(t *testing.T) {
		fixture := newMaterialPublishFixture(t)
		proposal, result := fixture.publish(t)

		sealed, err := publication.DecodeSnapshot(proposal.Batch.SnapshotRecord)
		require.NoError(t, err)
		sealedBlob, ok := sealed.SegmentBlob()
		require.True(t, ok)
		assert.Equal(t, publication.SnapshotBlobMIMEType, sealedBlob.MIMEType)
		assert.Equal(t, publication.SnapshotBlobMIMEType, proposalPackedBlob(proposal).MIMEType)
		assert.Equal(t, publicationstate.OutcomeCurrent, result.Outcome)
		assert.Equal(t, 1, fixture.transport.applyCount())

		committed, err := publication.DecodeSnapshot(fixture.transport.committed(proposal.Batch.SnapshotKey))
		require.NoError(t, err)
		committedBlob, ok := committed.SegmentBlob()
		require.True(t, ok)
		assert.Equal(t, publication.SnapshotBlobMIMEType, committedBlob.MIMEType)
	})

	t.Run("refuses-a-provider-media-type-that-differs", func(t *testing.T) {
		fixture := newMaterialPublishFixture(t)
		fixture.transport.setUploadMIME(publication.BlobMIMEType)
		proposal := fixture.prepare(t)

		_, publishErr := fixture.coordinator.PublishMaterial(ctx, proposal, proposal.Confirmation)
		requireMaterialRefusal(t, publishErr, "upload", "blob_mismatch")
		assert.Equal(t, 0, fixture.transport.applyCount())
		assert.Nil(t, fixture.transport.committed(proposal.Batch.SnapshotKey))

		attempt, err := fixture.store.LoadAttempt(ctx, proposal.Proposal.AttemptID)
		require.NoError(t, err)
		assert.Equal(t, publicationstate.AttemptUploadStarted, attempt.Lifecycle)
		_, present, err := fixture.store.Load(ctx)
		require.NoError(t, err)
		assert.False(t, present)
	})
}

func TestPublishMaterialRepeatedEntryContentsAcrossSegmentsReadBack(t *testing.T) {
	ctx := context.Background()
	fixture := newMaterialPublishFixture(t)
	targets := make([]model.Target, 0, 3)
	entries := make([]model.Entry, 0, 99)
	for _, id := range []string{"alpha", "beta", "gamma"} {
		targets = append(targets, model.Target{
			ID: id, Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: id, Kind: model.SelectionDirectory},
		})
		for index := range 33 {
			entries = append(entries, model.Entry{
				TargetID: id,
				File: &model.FileEntry{
					Path: id + "-" + string(rune('a'+index)) + ".conf", State: model.FilePresent,
					Kind: model.FileRegular, Content: []byte("synthetic repeated payload"), Mode: 0o600,
				},
			})
		}
	}
	fixture.snapshot = model.Snapshot{Version: model.SnapshotVersion, Targets: targets, Entries: entries}

	proposal, result := fixture.publish(t)
	require.Equal(t, publicationstate.OutcomeCurrent, result.Outcome)
	sealed, err := publication.DecodeSnapshot(proposal.Batch.SnapshotRecord)
	require.NoError(t, err)
	require.Len(t, sealed.Segments, 3)
	resolved, err := publication.ResolvePayload(
		sealed,
		publication.PayloadLimits{
			MaxEntries: publication.MaxSnapshotEntries, MaxEntryBytes: publication.MaxBlobBytes,
			MaxTotalBytes: publication.MaxBlobBytes,
		},
		func(blob publication.BlobReference) ([]byte, error) {
			payload := fixture.transport.blobs[string(blob.CID)]
			require.NotEmpty(t, payload)
			return payload, nil
		},
	)
	require.NoError(t, err)
	assert.Len(t, resolved.Entries, 99)
	accepted, err := fixture.store.ReadAcceptedMaterial(ctx, fixture.binding, result.Floor)
	require.NoError(t, err)
	assert.Len(t, accepted.Segments, 3)
}

func TestValidMaterialBindingAcceptsPublicExtraButNotSpacesExtra(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx",
		Vault:      [32]byte{0x01},
	}
	assert.True(t, validMaterialBinding(binding))

	binding.KeyLayout = publication.KeyLayoutExtra
	assert.True(t, validMaterialBinding(binding), "a public-repo proposal may carry an extra binding")

	binding.KeyLayout = "future"
	assert.False(t, validMaterialBinding(binding))

	spaces := publicationstate.Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    publicationstate.BackendSpaces,
		Repository: "at://did:plc:abcdefghijklmnopqrstuvwx/systems.lamb.dottie.vaultSnapshotV2/self",
		Vault:      [32]byte{0x02},
	}
	assert.True(t, validMaterialBinding(spaces))
	spaces.KeyLayout = publication.KeyLayoutExtra
	assert.False(t, validMaterialBinding(spaces))
}

func TestPreparePublishMaterialRefusesAHeadlessExtraChainForTheBoundVault(t *testing.T) {
	fixture := newATProtoMaterialFixture(t)
	extra := fixture.binding
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, fixture.binding)
	extraSnapshot, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	extraRecords := atprotoMaterialGenesisRecords(t, extra)
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: extraSnapshot}] =
		extraRecords[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	fixture.repository.setRecords(t, records)

	_, err = fixture.coordinator.PreparePublishMaterial(context.Background(), fixture.request())
	requireMaterialRefusal(t, err, "view", "view_invalid")
	assert.Equal(t, 0, fixture.repository.uploadCount())
	assert.Equal(t, 0, fixture.repository.applyCount())
}

func TestPreparePublishMaterialRefusesAnExtraGenesisOverAHeadlessOriginalSnapshot(t *testing.T) {
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	binding.KeyLayout = publication.KeyLayoutExtra
	fixture := newATProtoMaterialFixtureWithBinding(
		t, binding, newATProtoMaterialRepository(t, atprotoMaterialDID),
	)
	records := atprotoMaterialGenesisRecords(t, atprotoMaterialBinding(atprotoMaterialDID))
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	fixture.repository.setRecords(t, records)

	_, err := fixture.coordinator.PreparePublishMaterial(context.Background(), fixture.request())
	requireMaterialRefusal(t, err, "view", "view_invalid")
	assert.Equal(t, 0, fixture.repository.uploadCount())
	assert.Equal(t, 0, fixture.repository.applyCount())
}

type memoryProposalStore struct {
	mu      sync.Mutex
	records map[[16]byte]PublicationProposalRecord
}

func newMemoryProposalStore() *memoryProposalStore {
	return &memoryProposalStore{records: map[[16]byte]PublicationProposalRecord{}}
}

func (store *memoryProposalStore) List(context.Context) ([]PublicationProposalRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	records := make([]PublicationProposalRecord, 0, len(store.records))
	for _, record := range store.records {
		records = append(records, record)
	}
	return records, nil
}

func (store *memoryProposalStore) Issue(_ context.Context, record PublicationProposalRecord) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.records[record.PublicationID] = record
	return nil
}

func (store *memoryProposalStore) Consume(_ context.Context, publicationID [16]byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, found := store.records[publicationID]
	if !found {
		return ErrPublicationProposalAbsent
	}
	record.Consumed = true
	store.records[publicationID] = record
	return nil
}

func (store *memoryProposalStore) Delete(_ context.Context, publicationID [16]byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	delete(store.records, publicationID)
	return nil
}

func (store *memoryProposalStore) has(publicationID [16]byte) (PublicationProposalRecord, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, found := store.records[publicationID]
	return record, found
}

type stubAcceptedSource struct {
	mu       sync.Mutex
	payload  publication.Payload
	snapshot model.Snapshot
	err      error
	calls    int
}

func (source *stubAcceptedSource) ReadAcceptedPayload(context.Context) (AcceptedPublication, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	source.calls++
	if source.err != nil {
		return AcceptedPublication{}, source.err
	}
	if source.payload.Form != "" {
		return AcceptedPublication{Payload: source.payload}, nil
	}
	return AcceptedPublication{
		Payload: publication.Payload{
			Form: publication.PayloadFormPacked, Snapshot: clonePushTestSnapshot(source.snapshot),
		},
	}, nil
}

func (source *stubAcceptedSource) setPayload(payload publication.Payload) {
	source.mu.Lock()
	defer source.mu.Unlock()
	source.payload = payload
}

type publicationPushFixture struct {
	binding       publicationstate.Binding
	store         *publicationstate.Store
	directory     string
	transport     *materialTestTransport
	coordinator   *Coordinator
	paths         platform.Paths
	configuration config.Config
	reviews       *materialReviewSource
	records       *memoryProposalStore
	reader        *stubAcceptedSource
	publicationID [16]byte
}

func newPublicationPushFixture(t *testing.T) *publicationPushFixture {
	t.Helper()
	binding := publicationstate.Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x61},
	}
	binding.Repository = "at://" + binding.AccountDID
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := publicationstate.Open(directory, binding)
	require.NoError(t, err)
	paths := materialTestPaths(t)
	require.NoError(t, os.MkdirAll(filepath.Join(paths.Home, "config"), 0o700))
	require.NoError(
		t,
		os.WriteFile(filepath.Join(paths.Home, "config", "init.lua"), []byte("synthetic push payload"), 0o600),
	)
	coordinator, err := NewCoordinator(Dependencies{State: openCoordinatorState(t), Paths: paths})
	require.NoError(t, err)
	review := publicationstate.LocalReviewContext{
		SelectionDigest:   [32]byte{0x71},
		SelectionRevision: 1,
		ApprovalDigest:    [32]byte{0x72},
		ApprovalRevision:  1,
	}
	fixture := &publicationPushFixture{
		binding: binding, store: store, directory: directory,
		transport: newMaterialTestTransport(binding), coordinator: coordinator,
		paths: paths, reviews: newMaterialReviewSource(review), records: newMemoryProposalStore(),
		reader: &stubAcceptedSource{}, publicationID: [16]byte{0x73, 0x74},
		configuration: config.Config{Version: config.Version, Targets: []config.Target{{
			ID: "files", Source: model.SourceFiles, Mode: config.BackupOnly,
			Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}}},
	}
	t.Cleanup(func() { _ = fixture.store.Close() })
	return fixture
}

func (fixture *publicationPushFixture) request(
	publicationID [16]byte,
	record *PublicationProposalRecord,
) PublicationPushRequest {
	return PublicationPushRequest{
		Store: fixture.store, Transport: fixture.transport, Reader: fixture.reader, Records: fixture.records,
		Binding: fixture.binding, Configuration: fixture.configuration, Reviews: fixture.reviews,
		PublicationID: publicationID, Record: record,
	}
}

func (fixture *publicationPushFixture) publish(t *testing.T) PublicationPushPreparation {
	t.Helper()
	ctx := context.Background()
	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	require.False(t, preparation.NoOp)
	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.NoError(t, err)
	return preparation
}

func TestPreparePublicationPushIssuesOneRetainedRecordAndReprintsTheSameConfirmation(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	require.True(t, preparation.Issued)
	assert.False(t, preparation.Present)
	assert.Equal(t, fixture.publicationID, preparation.Proposal.PublicationID)
	assert.Equal(t, preparation.Proposal.Confirmation, preparation.Record.Confirmation)
	assert.Equal(t, publicationstate.AttemptPrepared, preparation.Record.Lifecycle)
	assert.False(t, preparation.Record.Consumed)
	assert.Equal(t, fixture.binding, preparation.Record.Binding)
	assert.Equal(t, preparation.Proposal.Proposal.CapturedGeneration, preparation.Record.Generation)
	assert.Equal(t, preparation.Proposal.Proposal.CandidateRecordCID, preparation.Record.CandidateRecordCID)
	assert.Equal(t, uint64(3), preparation.Record.Version)
	record, found := fixture.records.has(fixture.publicationID)
	require.True(t, found)
	assert.Equal(t, preparation.Record, record)
	assert.Equal(t, 0, fixture.transport.uploadCount(), "a review-only preparation uploaded a payload")
	assert.Zero(t, fixture.transport.sendCount(), "a review-only preparation dispatched writes")

	retained := record
	reattached, err := fixture.coordinator.PreparePublicationPush(
		ctx,
		fixture.request(fixture.publicationID, &retained),
	)
	require.NoError(t, err)
	assert.False(t, reattached.Issued)
	assert.Equal(
		t,
		preparation.Proposal.Confirmation,
		reattached.Proposal.Confirmation,
		"reattachment recomputed a different confirmation",
	)
	assert.Zero(t, fixture.transport.uploadCount(), "reattachment uploaded a payload")
}

func TestConfirmPublicationPushPublishesOnceAndDeletesTheRetainedRecord(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)

	result, err := fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, publicationstate.OutcomeCurrent, result.Outcome)
	assert.Equal(t, publicationstate.AttemptRetiredSuccess, result.Attempt.Lifecycle)
	assert.Equal(t, uint64(1), result.Floor.Revision)
	assert.Equal(t, 1, fixture.transport.uploadCount())
	assert.Equal(t, 1, fixture.transport.sendCount())
	_, found := fixture.records.has(fixture.publicationID)
	assert.False(t, found, "the retained record survived a terminal publication")

	require.NoError(t, fixture.records.Issue(ctx, preparation.Record))
	replayed, err := fixture.coordinator.PreparePublicationPush(
		ctx,
		fixture.request(fixture.publicationID, &preparation.Record),
	)
	require.ErrorIs(t, err, ErrPublicationProposalStale, "a retired attempt identity was not refused as stale")
	assert.Empty(t, replayed.Proposal.Confirmation)
	assert.Equal(t, 1, fixture.transport.sendCount())
	consumed, found := fixture.records.has(fixture.publicationID)
	require.True(t, found)
	assert.True(t, consumed.Consumed, "the stale record was not marked consumed")
}

func TestPreparePublicationPushRefusesAConsumedRecordWithoutDispatch(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	require.NoError(t, fixture.records.Consume(ctx, fixture.publicationID))

	consumed := preparation.Record
	consumed.Consumed = true
	_, err = fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, &consumed))
	require.ErrorIs(t, err, ErrPublicationProposalConsumed)
	assert.Zero(t, fixture.transport.uploadCount())
	assert.Zero(t, fixture.transport.sendCount())
	record, found := fixture.records.has(fixture.publicationID)
	require.True(t, found)
	assert.True(t, record.Consumed)
	assert.Equal(t, preparation.Proposal.Confirmation, record.Confirmation, "the consumed record was rewritten")
}

func TestPreparePublicationPushSurfacesAnActiveAttemptAndRefusesAbandonmentPastSubmission(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	fixture.transport.setFailBeforeCommit()
	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.Error(t, err)

	_, err = fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x76}, nil))
	require.ErrorIs(t, err, ErrPublicationProposalActive)
	_, err = fixture.coordinator.AbandonPublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.ErrorIs(t, err, ErrPublicationProposalUnresolved)
	active, has, activeErr := fixture.store.ActiveAttempt(ctx)
	require.NoError(t, activeErr)
	require.True(t, has)
	assert.Equal(t, publicationstate.AttemptMayHaveSubmitted, active.Lifecycle, "the unresolved attempt was abandoned")
}

func TestConfirmPublicationPushCleansUpAPreSubmissionFailure(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	fixture.transport.setPrepareError(errMaterialTestBatchShape)
	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.Error(t, err)

	_, has, activeErr := fixture.store.ActiveAttempt(ctx)
	require.NoError(t, activeErr)
	assert.False(t, has, "a pre-submission failure left a stranded active attempt")
	_, found := fixture.records.has(fixture.publicationID)
	assert.False(t, found, "a pre-submission failure left the retained record behind")
	assert.Equal(t, 0, fixture.transport.sendCount())
}
func TestAbandonPublicationPushWithoutAnAttemptOnlyConsumesTheRecord(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	_, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)

	attempt, err := fixture.coordinator.AbandonPublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	assert.Equal(t, [16]byte{}, attempt.ID)
	_, found := fixture.records.has(fixture.publicationID)
	assert.False(t, found)
}

func TestPreparePublicationPushReportsAnUnchangedCandidateAsNoOp(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	fixture.publish(t)

	setFileSetReaderFromAccepted(t, fixture)

	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x77, 0x78}, nil))
	require.NoError(t, err)
	assert.True(t, preparation.NoOp)
	assert.False(t, preparation.Issued)
	assert.Equal(t, uint64(1), preparation.Floor.Revision)
	assert.Equal(t, 1, fixture.transport.uploadCount(), "a no-op preparation uploaded a payload")
	assert.Equal(t, 1, fixture.transport.sendCount(), "a no-op preparation dispatched writes")
}

func TestPublicationProposalRecordVerificationRefusesIncompleteRecords(t *testing.T) {
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(
		context.Background(),
		fixture.request(fixture.publicationID, nil),
	)
	require.NoError(t, err)
	record := preparation.Record
	require.NoError(t, VerifyPublicationProposalRecord(record))

	cases := map[string]func(*PublicationProposalRecord){
		"version":           func(r *PublicationProposalRecord) { r.Version = 0 },
		"publication id":    func(r *PublicationProposalRecord) { r.PublicationID = [16]byte{} },
		"confirmation":      func(r *PublicationProposalRecord) { r.Confirmation = [32]byte{} },
		"selection digest":  func(r *PublicationProposalRecord) { r.Review.SelectionDigest = [32]byte{} },
		"approval revision": func(r *PublicationProposalRecord) { r.Review.ApprovalRevision = 0 },
		"binding":           func(r *PublicationProposalRecord) { r.Binding = publicationstate.Binding{} },
		"candidate record":  func(r *PublicationProposalRecord) { r.CandidateRecordCID = nil },
		"form":              func(r *PublicationProposalRecord) { r.Form = "archive" },
		"segments":          func(r *PublicationProposalRecord) { r.Segments = nil },
		"payload digest":    func(r *PublicationProposalRecord) { r.PayloadsDigest = [32]byte{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tampered := record
			mutate(&tampered)
			assert.ErrorIs(t, VerifyPublicationProposalRecord(tampered), ErrPublicationProposal)
		})
	}
}

func TestPublicationProposalRecordCarriesNoPayloadBytes(t *testing.T) {
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(
		context.Background(),
		fixture.request(fixture.publicationID, nil),
	)
	require.NoError(t, err)
	record := preparation.Record
	assert.Equal(t, fixture.binding.Vault, record.Binding.Vault)
	assert.NotEmpty(t, record.CandidateRecordCID)
	assert.Equal(t, publication.PayloadFormFileSet, record.Form)
	summaries, err := publicationstate.DecodeSegmentSummaries(record.Segments)
	require.NoError(t, err)
	require.Len(t, summaries, 1)
	assert.Equal(t, publicationstate.PayloadFormFileSet, summaries[0].Form)
	require.Len(t, summaries[0].Entries, 1)
	assert.NotEqual(t, [32]byte{}, record.PayloadsDigest)
	assert.Equal(t, 1, preparation.Targets)
	assert.Equal(t, 1, preparation.Entries)
}

func TestPreparePublicationPushBindsOneConfirmationToTheReviewAndCandidate(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	first, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x79, 0x7a}, nil))
	require.NoError(t, err)
	second, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x7b, 0x7c}, nil))
	require.NoError(t, err)
	assert.NotEqual(
		t,
		first.Proposal.Confirmation,
		second.Proposal.Confirmation,
		"a different publication identity reproduced the same confirmation",
	)

	fixture.reviews.set(
		publicationstate.LocalReviewContext{
			SelectionDigest:   [32]byte{0x7d},
			SelectionRevision: 2,
			ApprovalDigest:    [32]byte{0x7e},
			ApprovalRevision:  2,
		},
		config.Token{0x7f},
	)
	third, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x7b, 0x7c}, nil))
	require.NoError(t, err)
	assert.NotEqual(
		t,
		second.Proposal.Confirmation,
		third.Proposal.Confirmation,
		"a changed review identity reproduced the same confirmation",
	)

	require.NoError(
		t,
		os.WriteFile(
			filepath.Join(fixture.paths.Home, "config", "init.lua"),
			[]byte("changed candidate payload"),
			0o600,
		),
	)
	fourth, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x7b, 0x7c}, nil))
	require.NoError(t, err)
	assert.NotEqual(
		t,
		third.Proposal.Confirmation,
		fourth.Proposal.Confirmation,
		"a changed candidate reproduced the same confirmation",
	)

	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request([16]byte{0x7b, 0x7c}, nil),
		fourth,
		third.Proposal.Confirmation,
	)
	require.ErrorIs(t, err, ErrPublicationProposalStale)
	assert.Zero(t, fixture.transport.sendCount(), "a stale confirmation dispatched writes")
}

func clonePushTestSnapshot(snapshot model.Snapshot) model.Snapshot {
	cloned := snapshot
	cloned.Targets = append([]model.Target(nil), snapshot.Targets...)
	cloned.Entries = make([]model.Entry, len(snapshot.Entries))
	for index, entry := range snapshot.Entries {
		cloned.Entries[index] = entry
		if entry.File != nil {
			file := *entry.File
			file.Content = append([]byte(nil), entry.File.Content...)
			cloned.Entries[index].File = &file
		}
		if entry.Setting != nil {
			setting := *entry.Setting
			cloned.Entries[index].Setting = &setting
		}
	}
	return cloned
}

const (
	publicationApplyCrashHelperName = "TestApplyCrashHelper"
	publicationApplyCrashHomeEnv    = "DOTTIE_TEST_APPLY_CRASH_HOME"
	publicationApplyCrashJournalEnv = "DOTTIE_TEST_APPLY_CRASH_JOURNAL"
	publicationApplyCrashStageEnv   = "DOTTIE_TEST_APPLY_CRASH_STAGE"

	publicationApplyCrashWrittenStage = "written"
	publicationApplyCrashRenamedStage = "renamed"

	publicationApplyCrashTarget          = "changed.ini"
	publicationApplyCrashPreimage        = "before"
	publicationApplyCrashPostimage       = "after"
	publicationApplyCrashFloor           = uint64(1)
	publicationApplyCrashDeadline        = 30 * time.Second
	publicationApplyCrashJournalName     = "journal"
	publicationApplyCrashJournalDatabase = "journal.db"
)

var publicationApplyCrashVault = [32]byte{0x63, 0x72, 0x61, 0x73, 0x68}

type publicationApplyCrashCase struct {
	name        string
	state       publicationstate.JournalState
	stage       publicationstate.JournalStage
	destination string
	scratch     bool
	rewrite     bool
}

var publicationApplyCrashCases = []publicationApplyCrashCase{
	{
		name: string(publicationApplyHookJournaled), state: publicationstate.JournalStatePending,
		stage: publicationstate.JournalStageApplyPending, destination: publicationApplyCrashPreimage, rewrite: true,
	},
	{
		name:        publicationApplyCrashWrittenStage,
		state:       publicationstate.JournalStatePending,
		stage:       publicationstate.JournalStageApplyPending,
		destination: publicationApplyCrashPreimage,
		scratch:     true,
		rewrite:     true,
	},
	{
		name: publicationApplyCrashRenamedStage, state: publicationstate.JournalStatePending,
		stage: publicationstate.JournalStageApplyPending, destination: publicationApplyCrashPostimage,
	},
	{
		name: string(publicationApplyHookMutated), state: publicationstate.JournalStatePending,
		stage: publicationstate.JournalStageApplyPending, destination: publicationApplyCrashPostimage,
	},
	{
		name: string(publicationApplyHookCompleted), state: publicationstate.JournalStateApplied,
		stage: publicationstate.JournalStageApplyComplete, destination: publicationApplyCrashPostimage,
	},
}

type publicationApplyCrashFixture struct {
	paths             platform.Paths
	root              string
	journalDirectory  string
	positionDirectory string
	binding           publicationstate.Binding
	floorRecord       publicationstate.Floor
	target            config.Target
	portable          model.Target
	configuration     config.Config
	local             *PublicationLocalContext
	vault             [32]byte
	floor             uint64
}

type publicationApplyCrashRow struct {
	entry  int64
	state  publicationstate.JournalState
	stage  publicationstate.JournalStage
	backup *[32]byte
}

type publicationApplyCrashFileSystem struct {
	files.ApplyFileSystem

	killBeforeRename bool
	killAfterRename  bool
}

type publicationApplyCrashRoot struct {
	files.ApplyRoot

	crash publicationApplyCrashFileSystem
}

func (crash publicationApplyCrashFileSystem) OpenRoot(path string) (files.ApplyRoot, error) {
	root, err := crash.ApplyFileSystem.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return publicationApplyCrashRoot{ApplyRoot: root, crash: crash}, nil
}

func (root publicationApplyCrashRoot) Rename(oldname, newname string) error {
	if root.crash.killBeforeRename {
		publicationApplyCrashKill()
	}
	if err := root.ApplyRoot.Rename(oldname, newname); err != nil {
		return err
	}
	if root.crash.killAfterRename {
		publicationApplyCrashKill()
	}
	return nil
}

func publicationApplyCrashKill() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
}

func publicationApplyCrashFixtureAt(home, journalDirectory string) (publicationApplyCrashFixture, error) {
	paths := platform.Paths{
		Home:       home,
		ConfigHome: filepath.Join(home, ".config"),
		StateHome:  filepath.Join(home, ".state"),
		CacheHome:  filepath.Join(home, ".cache"),
		DataHome:   filepath.Join(home, ".data"),
	}
	target := config.Target{
		ID:     "crash-files",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "applied/tree", Kind: model.SelectionDirectory},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	portable, err := target.Model()
	if err != nil {
		return publicationApplyCrashFixture{}, err
	}
	local, err := NewPublicationLocalContext(paths, LocalFilesCapture{}, nil)
	if err != nil {
		return publicationApplyCrashFixture{}, err
	}
	return publicationApplyCrashFixture{
		paths: paths, root: filepath.Join(home, "applied", "tree"), journalDirectory: journalDirectory,
		target: target, portable: portable, configuration: configuration, local: local,
		vault: publicationApplyCrashVault, floor: publicationApplyCrashFloor,
	}, nil
}

func newPublicationApplyCrashFixture(t *testing.T) publicationApplyCrashFixture {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	fixture, err := publicationApplyCrashFixtureAt(
		home,
		filepath.Join(home, ".state", publicationApplyCrashJournalName),
	)
	require.NoError(t, err)
	for _, path := range []string{fixture.paths.ConfigHome, fixture.paths.StateHome, fixture.paths.CacheHome, fixture.paths.DataHome} {
		require.NoError(t, os.MkdirAll(path, 0o700))
	}
	require.NoError(t, os.MkdirAll(fixture.root, 0o700))
	require.NoError(
		t,
		os.WriteFile(fixture.path(publicationApplyCrashTarget), []byte(publicationApplyCrashPreimage), 0o600),
	)
	require.NoError(t, os.Mkdir(fixture.journalDirectory, 0o700))
	journal, err := publicationstate.OpenJournal(fixture.journalDirectory)
	require.NoError(t, err)
	require.NoError(t, journal.Close())

	position := newPublicationAcceptFixture(t)
	position.append(t, "synthetic crash position payload")
	proposal := position.stage(t, 0)
	fixture.floorRecord = position.accept(t, proposal, 0)
	require.Equal(t, publicationApplyCrashFloor, fixture.floorRecord.Revision)
	fixture.positionDirectory = position.directory
	fixture.binding = position.binding
	return fixture
}

func (fixture publicationApplyCrashFixture) path(name string) string {
	return filepath.Join(fixture.root, name)
}

func (fixture publicationApplyCrashFixture) read(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(content)
}

func (fixture publicationApplyCrashFixture) snapshot(entries map[string]string) model.Snapshot {
	return model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{fixture.portable},
		Entries: publicationPreviewFileEntries(fixture.target.ID, entries),
	}
}

func (fixture publicationApplyCrashFixture) request(journal *publicationstate.Journal) PublicationApplyRequest {
	return PublicationApplyRequest{
		Journal:       journal,
		Vault:         fixture.vault,
		FloorRevision: fixture.floor,
		Configuration: fixture.configuration,
		BaseSnapshot:  fixture.snapshot(map[string]string{publicationApplyCrashTarget: publicationApplyCrashPreimage}),
		RemoteSnapshot: fixture.snapshot(
			map[string]string{publicationApplyCrashTarget: publicationApplyCrashPostimage},
		),
		Roots: map[string]string{fixture.target.ID: fixture.root},
		Local: fixture.local,
	}
}

func (fixture publicationApplyCrashFixture) runCrashHelper(t *testing.T, stage string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), publicationApplyCrashDeadline)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+publicationApplyCrashHelperName+"$")
	command.Env = append(os.Environ(),
		publicationApplyCrashHomeEnv+"="+fixture.paths.Home,
		publicationApplyCrashJournalEnv+"="+fixture.journalDirectory,
		publicationApplyCrashStageEnv+"="+stage,
	)
	output, err := command.CombinedOutput()
	require.NoError(t, ctx.Err(), "crash helper %q hung: %s", stage, output)
	var exited *exec.ExitError
	require.ErrorAs(t, err, &exited, "crash helper %q did not die: %s", stage, output)
	status, ok := exited.Sys().(syscall.WaitStatus)
	require.True(t, ok, "crash helper %q reported no wait status: %s", stage, output)
	require.True(t, status.Signaled(), "crash helper %q exited instead of dying: %s", stage, output)
	assert.Equal(t, syscall.SIGKILL, status.Signal(), "crash helper %q was killed by another signal: %s", stage, output)
}

func (fixture publicationApplyCrashFixture) scratch(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(fixture.root)
	require.NoError(t, err)
	paths := make([]string, 0)
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "."+publicationApplyCrashTarget+".dottie-") && strings.HasSuffix(name, ".tmp") {
			paths = append(paths, fixture.path(name))
		}
	}
	return paths
}

func (fixture publicationApplyCrashFixture) rows(t *testing.T) []publicationApplyCrashRow {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(fixture.journalDirectory, publicationApplyCrashJournalDatabase))
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	result, err := db.Query("SELECT entry,state,stage,backup_digest FROM journal ORDER BY entry")
	require.NoError(t, err)
	defer func() { require.NoError(t, result.Close()) }()
	rows := make([]publicationApplyCrashRow, 0)
	for result.Next() {
		var entry int64
		var state, stage string
		var backup any
		require.NoError(t, result.Scan(&entry, &state, &stage, &backup))
		row := publicationApplyCrashRow{
			entry: entry,
			state: publicationstate.JournalState(state),
			stage: publicationstate.JournalStage(stage),
		}
		if backup != nil {
			digest, ok := backup.([]byte)
			require.True(t, ok, "journal entry %d holds a non-blob backup digest", entry)
			require.Len(t, digest, 32)
			var value [32]byte
			copy(value[:], digest)
			row.backup = &value
		}
		rows = append(rows, row)
	}
	require.NoError(t, result.Err())
	return rows
}

func (fixture publicationApplyCrashFixture) assertFloorUnchanged(t *testing.T) {
	t.Helper()
	store, err := publicationstate.Open(fixture.positionDirectory, fixture.binding)
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	floor, present, err := store.Load(context.Background())
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, fixture.floorRecord.Revision, floor.Revision)
	assert.Equal(t, fixture.floorRecord.Generation, floor.Generation)
}

func TestApplyCrashHelper(t *testing.T) {
	stage := os.Getenv(publicationApplyCrashStageEnv)
	if stage == "" {
		t.Skip("the crash helper runs only as the re-executed child of the crash harness")
	}
	fixture, err := publicationApplyCrashFixtureAt(
		os.Getenv(publicationApplyCrashHomeEnv),
		os.Getenv(publicationApplyCrashJournalEnv),
	)
	require.NoError(t, err)
	journal, err := publicationstate.OpenJournal(fixture.journalDirectory)
	require.NoError(t, err)
	defer func() { _ = journal.Close() }()
	publicationApplyStageHook = func(reached publicationApplyHookStage) {
		if string(reached) == stage {
			publicationApplyCrashKill()
		}
	}
	request := fixture.request(journal)
	switch stage {
	case publicationApplyCrashWrittenStage:
		request.FileSystem = publicationApplyCrashFileSystem{
			ApplyFileSystem:  files.DefaultApplyFileSystem(),
			killBeforeRename: true,
		}
	case publicationApplyCrashRenamedStage:
		request.FileSystem = publicationApplyCrashFileSystem{
			ApplyFileSystem: files.DefaultApplyFileSystem(),
			killAfterRename: true,
		}
	}
	_, err = ApplyPublication(context.Background(), request)
	require.NoError(t, err)
}

func TestApplyCrashStagesLeaveARecoverableJournal(t *testing.T) {
	for _, testCase := range publicationApplyCrashCases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newPublicationApplyCrashFixture(t)
			destination := fixture.path(publicationApplyCrashTarget)
			preimage, err := os.Lstat(destination)
			require.NoError(t, err)

			fixture.runCrashHelper(t, testCase.name)

			journal, err := publicationstate.OpenJournal(fixture.journalDirectory)
			require.NoError(t, err)
			defer func() { assert.NoError(t, journal.Close()) }()
			lease, err := journal.AcquireApplyLease(context.Background())
			require.NoError(t, err)
			require.NoError(t, lease.Close())

			rows := fixture.rows(t)
			require.Len(t, rows, 1)
			assert.Equal(t, testCase.state, rows[0].state)
			assert.Equal(t, testCase.stage, rows[0].stage)
			require.NotNil(t, rows[0].backup)
			backup, err := journal.BackupBytes(context.Background(), *rows[0].backup)
			require.NoError(t, err)
			assert.Equal(t, publicationApplyCrashPreimage, string(backup))

			assert.Equal(t, testCase.destination, fixture.read(t, destination))
			destinationInfo, err := os.Lstat(destination)
			require.NoError(t, err)
			assert.Equal(t, int64(len(testCase.destination)), destinationInfo.Size())
			if testCase.rewrite {
				assert.True(t, os.SameFile(preimage, destinationInfo))
			}
			scratch := fixture.scratch(t)
			if testCase.scratch {
				require.Len(t, scratch, 1)
				assert.Equal(t, publicationApplyCrashPostimage, fixture.read(t, scratch[0]))
			} else {
				assert.Empty(t, scratch)
			}

			fixture.assertFloorUnchanged(t)

			if testCase.scratch {
				_, err = ApplyPublication(context.Background(), fixture.request(journal))
				requirePublicationApplyRefusal(t, err, "apply-plan", "plan_unresolved")
				resolved := fixture.rows(t)
				require.Len(t, resolved, 1)
				assert.Equal(t, publicationstate.JournalStateFailed, resolved[0].state)
				assert.Equal(t, publicationstate.JournalStageApplyFailed, resolved[0].stage)
				for _, path := range scratch {
					require.NoError(t, os.Remove(path))
				}
			}

			before, err := os.Lstat(destination)
			require.NoError(t, err)
			report, err := ApplyPublication(context.Background(), fixture.request(journal))
			require.NoError(t, err)
			after, err := os.Lstat(destination)
			require.NoError(t, err)
			require.Len(t, report.Entries, 1)
			assert.Equal(t, publicationApplyCrashPostimage, fixture.read(t, destination))
			if testCase.rewrite {
				assert.Equal(t, PublicationApplyWrite, report.Entries[0].Operation)
				assert.Equal(t, publicationstate.JournalStateApplied, report.Entries[0].State)
				assert.Equal(t, 1, report.Applied)
				assert.Equal(t, 0, report.Unchanged)
				assert.Equal(t, uint64(len(publicationApplyCrashPostimage)), report.BytesWritten)
				assert.False(t, os.SameFile(preimage, after))
				assert.False(t, os.SameFile(before, after))
			} else {
				assert.Equal(t, PublicationApplyUnchanged, report.Entries[0].Operation)
				assert.Equal(t, publicationstate.JournalState(""), report.Entries[0].State)
				assert.Zero(t, report.Entries[0].Journal)
				assert.Equal(t, 0, report.Applied)
				assert.Equal(t, 1, report.Unchanged)
				assert.Equal(t, uint64(0), report.BytesWritten)
				assert.True(t, os.SameFile(before, after))
				assert.Equal(t, before.ModTime(), after.ModTime())
			}

			settled := fixture.rows(t)
			if testCase.rewrite {
				require.Len(t, settled, 2)
				assert.Equal(t, publicationstate.JournalStateFailed, settled[0].state)
				assert.Equal(t, publicationstate.JournalStageApplyFailed, settled[0].stage)
				assert.Equal(t, publicationstate.JournalStateApplied, settled[1].state)
				assert.Equal(t, publicationstate.JournalStageApplyComplete, settled[1].stage)
			} else {
				require.Len(t, settled, 1)
				assert.Equal(t, publicationstate.JournalStateApplied, settled[0].state)
				assert.Equal(t, publicationstate.JournalStageApplyComplete, settled[0].stage)
			}
			require.NoError(t, journal.CheckAdmission(context.Background(), fixture.floor))
			fixture.assertFloorUnchanged(t)
		})
	}
}

type publicationAcceptRecord struct {
	block   publicationstate.SnapshotBlock
	payload []byte
}

type publicationAcceptFixture struct {
	directory string
	binding   publicationstate.Binding
	context   publicationstate.SuppliedContext
	records   []publicationAcceptRecord
}

func newPublicationAcceptFixture(t *testing.T) *publicationAcceptFixture {
	t.Helper()
	binding := publicationstate.Binding{
		AccountDID: "did:plc:abcdefghijklmnopqrstuvwx",
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x41, 0x52, 0x63},
	}
	binding.Repository = "at://" + binding.AccountDID
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := publicationstate.Open(directory, binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	return &publicationAcceptFixture{
		directory: directory,
		binding:   binding,
		context: publicationstate.SuppliedContext{
			RepositoryRevision: "synthetic-accept-revision",
			RepositoryDigest:   []byte{0x11, 0x12},
		},
	}
}

func (fixture *publicationAcceptFixture) append(t *testing.T, content string) publicationAcceptRecord {
	t.Helper()
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{{
			ID: "synthetic-files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "synthetic", Kind: model.SelectionDirectory},
		}},
		Entries: []model.Entry{
			{
				TargetID: "synthetic-files",
				File: &model.FileEntry{
					Path:    "settings.ini",
					State:   model.FilePresent,
					Kind:    model.FileRegular,
					Content: []byte(content),
					Mode:    0o600,
				},
			},
		},
	}
	packed, err := packed.Pack(snapshot)
	require.NoError(t, err)
	blobCID, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	sequence := uint64(len(fixture.records))
	var parent []byte
	if sequence > 0 {
		parent, err = publication.RecordCID(fixture.records[sequence-1].block.Raw)
		require.NoError(t, err)
	}
	record := publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          fixture.binding.Vault,
		PublicationSeq: sequence,
		Parent:         parent,
		Segments: []publication.SnapshotSegment{{
			Target: snapshot.Targets[0], Form: publication.SegmentFormPacked,
			Blob: publication.BlobReference{
				CID:      blobCID,
				Size:     uint64(len(packed.Payload)),
				MIMEType: publication.SnapshotBlobMIMEType,
			},
		}},
	}
	record.PublicationID[15] = byte(sequence + 1)
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	key, err := publication.SequenceKey(sequence)
	require.NoError(t, err)
	appended := publicationAcceptRecord{
		block:   publicationstate.SnapshotBlock{Key: key, Raw: raw},
		payload: packed.Payload,
	}
	fixture.records = append(fixture.records, appended)
	return appended
}

func (fixture *publicationAcceptFixture) observation(t *testing.T) publicationstate.Observation {
	t.Helper()
	require.NotEmpty(t, fixture.records)
	blocks := make([]publicationstate.SnapshotBlock, 0, len(fixture.records))
	for _, record := range fixture.records {
		blocks = append(blocks, record.block)
	}
	terminal := fixture.records[len(fixture.records)-1]
	terminalRecord, err := publication.DecodeSnapshot(terminal.block.Raw)
	require.NoError(t, err)
	terminalCID, err := publication.RecordCID(terminal.block.Raw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: fixture.binding.Vault,
		PublicationSeq: terminalRecord.PublicationSeq, SnapshotCID: terminalCID,
	})
	require.NoError(t, err)
	return publicationstate.Observation{
		Origin: fixture.binding, SuppliedContext: fixture.context, Head: head, Snapshots: blocks,
	}
}

func (fixture *publicationAcceptFixture) stage(t *testing.T, floorRevision uint64) PublicationAcceptProposal {
	t.Helper()
	terminal := fixture.records[len(fixture.records)-1]
	proposal, err := StagePublicationAccept(context.Background(), PublicationAcceptStageRequest{
		Directory: fixture.directory, Binding: fixture.binding, FloorRevision: floorRevision,
		Observation: fixture.observation(t), Payload: terminal.payload,
	})
	require.NoError(t, err)
	return proposal
}

func (fixture *publicationAcceptFixture) accept(
	t *testing.T,
	proposal PublicationAcceptProposal,
	floorRevision uint64,
) publicationstate.Floor {
	t.Helper()
	floor, err := AcceptPublication(context.Background(), PublicationAcceptRequest{
		Directory: fixture.directory, Binding: fixture.binding, Mode: proposal.Mode, FloorRevision: floorRevision,
		StateToken: proposal.StateToken, Confirmation: proposal.Confirmation,
		Observation: fixture.observation(t), Payload: fixture.records[len(fixture.records)-1].payload,
	})
	require.NoError(t, err)
	return floor
}

func (fixture *publicationAcceptFixture) loadedFloor(t *testing.T) publicationstate.Floor {
	t.Helper()
	store, err := publicationstate.Open(fixture.directory, fixture.binding)
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	floor, present, err := store.Load(context.Background())
	require.NoError(t, err)
	require.True(t, present)
	return floor
}

func assertPublicationAcceptFailure(t *testing.T, err error, stage, reason string) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPublicationAccept)
	var refusal *publicationAcceptError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, stage, refusal.Stage())
	assert.Equal(t, reason, refusal.Reason())
}

func TestStagePublicationAcceptUsesFirstUseWithoutAFloorThenAdvances(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	first := fixture.stage(t, 0)
	assert.Equal(t, publicationstate.ModeFirstUse, first.Mode)
	assert.NotEqual(t, [32]byte{}, first.StateToken)
	assert.NotEqual(t, [32]byte{}, first.Confirmation)
	assert.NotEqual(t, [32]byte{}, first.ObservationDigest)

	accepted := fixture.accept(t, first, 0)
	assert.Equal(t, uint64(1), accepted.Revision)
	assert.Equal(t, uint64(1), accepted.Generation)
	assert.Equal(t, first.ObservationDigest, accepted.ObservationDigest)

	fixture.append(t, "synthetic accept payload two")
	second := fixture.stage(t, accepted.Revision)
	assert.Equal(t, publicationstate.ModeAdvance, second.Mode)
	assert.Equal(t, [32]byte{}, second.Confirmation, "an advance accept carries no confirmation")
	assert.NotEqual(t, first.ObservationDigest, second.ObservationDigest)
	assert.NotEqual(t, first.StateToken, second.StateToken)

	advanced := fixture.accept(t, second, accepted.Revision)
	assert.Equal(t, accepted.Revision+1, advanced.Revision)
	assert.Equal(t, accepted.Generation, advanced.Generation)
	terminal, err := publication.DecodeSnapshot(fixture.records[1].block.Raw)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), terminal.PublicationSeq)
	assert.Equal(t, terminal.PublicationSeq, advanced.Sequence)
}

func TestStagePublicationAcceptRefusesAFloorRevisionThatMoved(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	first := fixture.stage(t, 0)
	accepted := fixture.accept(t, first, 0)

	fixture.append(t, "synthetic accept payload two")
	_, err := StagePublicationAccept(context.Background(), PublicationAcceptStageRequest{
		Directory: fixture.directory, Binding: fixture.binding, FloorRevision: accepted.Revision + 1,
		Observation: fixture.observation(t), Payload: fixture.records[1].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-position", "revision_moved")
	require.ErrorIs(t, err, errPublicationAcceptRevision)

	_, err = AcceptPublication(context.Background(), PublicationAcceptRequest{
		Directory: fixture.directory, Binding: fixture.binding, Mode: publicationstate.ModeAdvance,
		FloorRevision: accepted.Revision + 1, StateToken: first.StateToken, Confirmation: [32]byte{},
		Observation: fixture.observation(t), Payload: fixture.records[1].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-position", "revision_moved")

	floor := fixture.loadedFloor(t)
	assert.Equal(t, accepted.Revision, floor.Revision)
	assert.Equal(t, first.ObservationDigest, floor.ObservationDigest)
}

func TestAcceptPublicationRefusesAStaleStateToken(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	first := fixture.stage(t, 0)
	accepted := fixture.accept(t, first, 0)

	fixture.append(t, "synthetic accept payload two")
	stale := fixture.stage(t, accepted.Revision)
	fixture.accept(t, stale, accepted.Revision)
	current := fixture.loadedFloor(t)
	assert.Equal(t, accepted.Revision+1, current.Revision)

	_, err := AcceptPublication(context.Background(), PublicationAcceptRequest{
		Directory: fixture.directory, Binding: fixture.binding, Mode: stale.Mode, FloorRevision: current.Revision,
		StateToken: stale.StateToken, Confirmation: stale.Confirmation,
		Observation: fixture.observation(t), Payload: fixture.records[1].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-material", "material_refused")
	var stateError *publicationstate.Error
	require.ErrorAs(t, err, &stateError)
	assert.Equal(t, publicationstate.ErrConsent, stateError.Class())
	assert.Equal(t, publicationstate.ReasonStale, stateError.Reason())
	assert.Equal(t, current.Revision, fixture.loadedFloor(t).Revision)
}

func TestAcceptPublicationRefusesAReplacementFloor(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	first := fixture.stage(t, 0)
	accepted := fixture.accept(t, first, 0)

	fixture.append(t, "synthetic accept payload two")
	proposal := fixture.stage(t, accepted.Revision)
	_, err := AcceptPublication(context.Background(), PublicationAcceptRequest{
		Directory: fixture.directory, Binding: fixture.binding, Mode: publicationstate.ModeReplaceFloor,
		FloorRevision: accepted.Revision, StateToken: proposal.StateToken, Confirmation: proposal.Confirmation,
		Observation: fixture.observation(t), Payload: fixture.records[1].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-input", "mode_refused")
	assert.Equal(t, accepted.Revision, fixture.loadedFloor(t).Revision)
}

func TestAcceptPublicationRefusesMaterialTheProposalWasNotStagedFrom(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	first := fixture.stage(t, 0)
	accepted := fixture.accept(t, first, 0)

	fixture.append(t, "synthetic accept payload two")
	proposal := fixture.stage(t, accepted.Revision)
	_, err := AcceptPublication(context.Background(), PublicationAcceptRequest{
		Directory: fixture.directory, Binding: fixture.binding, Mode: proposal.Mode, FloorRevision: accepted.Revision,
		StateToken: proposal.StateToken, Confirmation: proposal.Confirmation,
		Observation: fixture.observation(t), Payload: fixture.records[0].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-material", "material_refused")
	assert.Equal(t, accepted.Revision, fixture.loadedFloor(t).Revision)
}

func TestAcceptPublicationRefusesFirstUseWhenAFloorExists(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	first := fixture.stage(t, 0)
	accepted := fixture.accept(t, first, 0)

	_, err := AcceptPublication(context.Background(), PublicationAcceptRequest{
		Directory: fixture.directory, Binding: fixture.binding, Mode: publicationstate.ModeFirstUse,
		FloorRevision: 0, StateToken: first.StateToken, Confirmation: first.Confirmation,
		Observation: fixture.observation(t), Payload: fixture.records[0].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-position", "revision_moved")
	assert.Equal(t, accepted.Revision, fixture.loadedFloor(t).Revision)
}

func TestStagePublicationAcceptRefusesAProviderRecordThatIsNotAForwardExtension(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	first := fixture.stage(t, 0)
	accepted := fixture.accept(t, first, 0)

	diverged := newPublicationAcceptFixture(t)
	diverged.directory, diverged.binding, diverged.context = fixture.directory, fixture.binding, fixture.context
	record := diverged.append(t, "synthetic accept payload diverged")
	_, err := StagePublicationAccept(context.Background(), PublicationAcceptStageRequest{
		Directory: fixture.directory, Binding: fixture.binding, FloorRevision: accepted.Revision,
		Observation: diverged.observation(t), Payload: record.payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-prepare", "proposal_refused")
	var stateError *publicationstate.Error
	require.ErrorAs(t, err, &stateError)
	assert.Equal(t, publicationstate.ErrContinuity, stateError.Class())
	assert.Equal(t, publicationstate.ReasonFork, stateError.Reason())
	assert.Equal(t, accepted.Revision, fixture.loadedFloor(t).Revision)
}

func TestStagePublicationAcceptRefusesAnUnusablePositionStoreOrPayload(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	missing := t.TempDir()
	require.NoError(t, os.Chmod(missing, 0o700))
	_, err := StagePublicationAccept(context.Background(), PublicationAcceptStageRequest{
		Directory: missing, Binding: fixture.binding, FloorRevision: 0,
		Observation: fixture.observation(t), Payload: fixture.records[0].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-position", "position_absent")
	_, statErr := os.Lstat(missing + "/publication.db")
	require.ErrorIs(t, statErr, os.ErrNotExist, "staging created the position store")

	_, err = StagePublicationAccept(context.Background(), PublicationAcceptStageRequest{
		Directory: fixture.directory, Binding: fixture.binding, FloorRevision: 0,
		Observation: fixture.observation(t), Payload: nil,
	})
	assertPublicationAcceptFailure(t, err, "accept-input", "request_invalid")
}

func TestStagePublicationAcceptRefusesPayloadThatIsNotTheObservedRecord(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	first := fixture.append(t, "synthetic accept payload")
	second := fixture.append(t, "synthetic accept payload two")
	_, err := StagePublicationAccept(context.Background(), PublicationAcceptStageRequest{
		Directory: fixture.directory, Binding: fixture.binding, FloorRevision: 0,
		Observation: fixture.observation(t), Payload: first.payload,
	})
	require.Error(t, err)
	assertPublicationAcceptFailure(t, err, "accept-prepare", "proposal_refused")
	assert.NotEqual(t, second.payload, first.payload)
}

func TestAcceptPublicationRefusesAModeThatDoesNotMatchTheStore(t *testing.T) {
	fixture := newPublicationAcceptFixture(t)
	fixture.append(t, "synthetic accept payload")
	proposal := fixture.stage(t, 0)
	require.Equal(t, publicationstate.ModeFirstUse, proposal.Mode)

	_, err := AcceptPublication(context.Background(), PublicationAcceptRequest{
		Directory: fixture.directory, Binding: fixture.binding, Mode: publicationstate.ModeAdvance,
		FloorRevision: 0, StateToken: proposal.StateToken, Confirmation: [32]byte{},
		Observation: fixture.observation(t), Payload: fixture.records[0].payload,
	})
	assertPublicationAcceptFailure(t, err, "accept-position", "mode_refused")

	store, err := publicationstate.Open(fixture.directory, fixture.binding)
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	_, present, err := store.Load(context.Background())
	require.NoError(t, err)
	assert.False(t, present, "a refused mode created a floor")
}

func packedBlobFromSummaries(summaries []publicationstate.SegmentSummary) publication.BlobReference {
	for _, summary := range summaries {
		if summary.Form == publicationstate.PayloadFormPacked {
			return publication.BlobReference{
				CID: summary.BlobCID, Size: summary.BlobSize, MIMEType: publication.SnapshotBlobMIMEType,
			}
		}
	}
	return publication.BlobReference{}
}

func floorPackedBlob(floor publicationstate.Floor) publication.BlobReference {
	return packedBlobFromSummaries(floor.Segments)
}

func proposalPackedBlob(proposal MaterialPublishProposal) publication.BlobReference {
	return packedBlobFromSummaries(proposal.Proposal.CandidateSegments)
}

func proposalPackedPayload(proposal MaterialPublishProposal) []byte {
	for index, summary := range proposal.Proposal.CandidateSegments {
		if summary.Form == publicationstate.PayloadFormPacked && index < len(proposal.Candidate.Payloads) {
			return proposal.Candidate.Payloads[index]
		}
	}
	return nil
}

func floorFileSet(floor publicationstate.Floor) []publicationstate.PayloadEntryReference {
	for _, summary := range floor.Segments {
		if summary.Form == publicationstate.PayloadFormFileSet {
			return summary.Entries
		}
	}
	return nil
}

func acceptedEntriesOf(material publicationstate.AcceptedMaterial) []publicationstate.AcceptedMaterialEntry {
	entries := make([]publicationstate.AcceptedMaterialEntry, 0)
	for _, segment := range material.Segments {
		entries = append(entries, segment.Entries...)
	}
	return entries
}

func recordFileSetEntries(record publication.SnapshotRecord) []publication.SnapshotEntry {
	entries, _ := record.SegmentEntries()
	return entries
}

func publicationPreviewFileEntries(targetID string, values map[string]string) []model.Entry {
	entries := make([]model.Entry, 0, len(values))
	for path, value := range values {
		entries = append(
			entries,
			model.Entry{
				TargetID: targetID,
				File: &model.FileEntry{
					Path:    path,
					State:   model.FilePresent,
					Kind:    model.FileRegular,
					Content: []byte(value),
					Mode:    0o600,
				},
			},
		)
	}
	return entries
}
