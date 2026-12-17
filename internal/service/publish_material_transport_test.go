package service

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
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
