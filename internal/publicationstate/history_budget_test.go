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
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestHistoryReturnsLargestCompleteByteBoundedPrefix(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	firstObs := f.observation(1)
	firstValidated, err := validateObservation(firstObs, f.binding, DefaultLimits())
	require.NoError(t, err)
	secondObs := f.observation(2)
	secondValidated, err := validateObservation(secondObs, f.binding, DefaultLimits())
	require.NoError(t, err)
	var dbid [32]byte
	dbid[0] = 0x71
	firstTrace := resolvedTrace{
		refs:    []RecordReference{firstValidated.candidate.ref},
		records: []validatedRecord{firstValidated.candidate},
		stop:    "first_use",
	}
	firstFloor := buildFloor(dbid, f.binding, firstValidated, stateSnapshot{}, firstTrace, ModeFirstUse)
	firstBody, err := makeEventBody(
		ModeFirstUse,
		"",
		nil,
		firstFloor,
		firstTrace.refs,
		"first_use",
		firstValidated.observationDigest,
		firstValidated.setDigest,
	)
	require.NoError(t, err)
	firstDigest := domainHash("systems.lamb.dottie.local-publication-event.v1", firstBody)
	firstFloor.AcceptedEventDigest = firstDigest
	firstBytes := uint64(len(firstBody)+32+8) + recordLogicalBytes(firstValidated.candidate)
	secondTrace := resolvedTrace{
		refs:    []RecordReference{secondValidated.candidate.ref},
		records: []validatedRecord{secondValidated.candidate},
		stop:    "joined",
	}
	secondState := stateSnapshot{floor: &firstFloor, revision: 1, generation: 1}
	secondFloor := buildFloor(dbid, f.binding, secondValidated, secondState, secondTrace, ModeAdvance)
	secondBody, err := makeEventBody(
		ModeAdvance,
		"",
		&firstFloor,
		secondFloor,
		secondTrace.refs,
		"joined",
		secondValidated.observationDigest,
		secondValidated.setDigest,
	)
	require.NoError(t, err)
	secondDigest := domainHash("systems.lamb.dottie.local-publication-event.v1", secondBody)
	secondFloor.AcceptedEventDigest = secondDigest
	secondBytes := uint64(
		len(secondBody)+32+8,
	) + recordLogicalBytes(
		secondValidated.candidate,
	) + recordLogicalBytes(
		firstValidated.candidate,
	)
	budget := max(secondBytes, firstBytes)
	require.Greater(t, firstBytes+secondBytes, budget)
	limits := DefaultLimits()
	limits.HistoryEvidenceBytes = budget
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	store, err := OpenWithLimits(directory, f.binding, limits)
	require.NoError(t, err)
	defer store.Close()
	proposal, err := store.Prepare(ctx, ModeFirstUse, firstObs, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, proposal.StateToken, firstObs, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	advance, err := store.Prepare(ctx, ModeAdvance, secondObs, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeAdvance, advance.StateToken, secondObs, f.payload, [32]byte{})
	require.NoError(t, err)
	page, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	assert.True(t, page.HasMore)
	assert.Equal(t, uint64(1), page.NextRevision)
	next, err := store.History(ctx, page.NextRevision, 10)
	require.NoError(t, err)
	require.Len(t, next.Events, 1)
	assert.False(t, next.HasMore)
	assert.Equal(t, uint64(2), next.NextRevision)
}

func TestHistoryAnchorAdmissionRejectsOneByteUnderStandaloneEvent(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	firstObs := f.observation(1)
	v0, err := validateObservation(firstObs, f.binding, DefaultLimits())
	require.NoError(t, err)
	secondObs := f.observation(2)
	v1, err := validateObservation(secondObs, f.binding, DefaultLimits())
	require.NoError(t, err)
	var dbid [32]byte
	dbid[0] = 0x71
	t0 := resolvedTrace{
		refs:    []RecordReference{v0.candidate.ref},
		records: []validatedRecord{v0.candidate},
		stop:    "first_use",
	}
	floor0 := buildFloor(dbid, f.binding, v0, stateSnapshot{}, t0, ModeFirstUse)
	body0, err := makeEventBody(ModeFirstUse, "", nil, floor0, t0.refs, "first_use", v0.observationDigest, v0.setDigest)
	require.NoError(t, err)
	firstBytes := uint64(len(body0)+40) + independentRecordBytes(t, f.blocks[0])
	t1 := resolvedTrace{
		refs:    []RecordReference{v1.candidate.ref},
		records: []validatedRecord{v1.candidate},
		stop:    "joined",
	}
	state1 := stateSnapshot{floor: &floor0, revision: 1, generation: 1}
	floor1 := buildFloor(dbid, f.binding, v1, state1, t1, ModeAdvance)
	body1, err := makeEventBody(ModeAdvance, "", &floor0, floor1, t1.refs, "joined", v1.observationDigest, v1.setDigest)
	require.NoError(t, err)
	secondBytes := uint64(
		len(body1)+40,
	) + independentRecordBytes(
		t,
		f.blocks[1],
	) + independentRecordBytes(
		t,
		f.blocks[0],
	)
	require.Greater(t, secondBytes, firstBytes)
	budget := secondBytes - 1
	require.GreaterOrEqual(t, budget, firstBytes)
	limits := DefaultLimits()
	limits.HistoryEvidenceBytes = budget
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	store, err := OpenWithLimits(dir, f.binding, limits)
	require.NoError(t, err)
	defer store.Close()
	first, err := store.Prepare(ctx, ModeFirstUse, firstObs, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, first.StateToken, firstObs, f.payload, first.Confirmation)
	require.NoError(t, err)
	advance, err := store.Prepare(ctx, ModeAdvance, secondObs, f.payload)
	require.NoError(t, err)
	before := readLogicalRows(t, store.db)
	result, err := store.Accept(ctx, ModeAdvance, advance.StateToken, secondObs, f.payload, [32]byte{})
	requireErrorMetadata(t, err, ErrLimit, StageAccept, ReasonCapacity)
	assert.Equal(t, Floor{}, result)
	assert.Equal(t, before, readLogicalRows(t, store.db))
	page, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	assert.False(t, page.HasMore)
}

func TestHistoryAnchorPagingChargesOldFloorAtNonzeroCursor(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	for seq := range uint64(3) {
		f.appendRecord(t, seq)
	}
	obs0 := f.observation(1)
	v0, err := validateObservation(obs0, f.binding, DefaultLimits())
	require.NoError(t, err)
	obs1 := f.observation(2)
	v1, err := validateObservation(obs1, f.binding, DefaultLimits())
	require.NoError(t, err)
	obs2 := f.observation(3)
	v2, err := validateObservation(obs2, f.binding, DefaultLimits())
	require.NoError(t, err)
	var dbid [32]byte
	dbid[0] = 0x72
	t0 := resolvedTrace{
		refs:    []RecordReference{v0.candidate.ref},
		records: []validatedRecord{v0.candidate},
		stop:    "first_use",
	}
	floor0 := buildFloor(dbid, f.binding, v0, stateSnapshot{}, t0, ModeFirstUse)
	body0, err := makeEventBody(ModeFirstUse, "", nil, floor0, t0.refs, "first_use", v0.observationDigest, v0.setDigest)
	require.NoError(t, err)
	floor0.AcceptedEventDigest = domainHash("systems.lamb.dottie.local-publication-event.v1", body0)
	t1 := resolvedTrace{
		refs:    []RecordReference{v1.candidate.ref},
		records: []validatedRecord{v1.candidate},
		stop:    "joined",
	}
	floor1 := buildFloor(
		dbid,
		f.binding,
		v1,
		stateSnapshot{floor: &floor0, revision: 1, generation: 1},
		t1,
		ModeAdvance,
	)
	body1, err := makeEventBody(ModeAdvance, "", &floor0, floor1, t1.refs, "joined", v1.observationDigest, v1.setDigest)
	require.NoError(t, err)
	floor1.AcceptedEventDigest = domainHash("systems.lamb.dottie.local-publication-event.v1", body1)
	t2 := resolvedTrace{
		refs:    []RecordReference{v2.candidate.ref},
		records: []validatedRecord{v2.candidate},
		stop:    "joined",
	}
	floor2 := buildFloor(
		dbid,
		f.binding,
		v2,
		stateSnapshot{floor: &floor1, revision: 2, generation: 1},
		t2,
		ModeAdvance,
	)
	body2, err := makeEventBody(ModeAdvance, "", &floor1, floor2, t2.refs, "joined", v2.observationDigest, v2.setDigest)
	require.NoError(t, err)
	event2 := uint64(len(body1)+40) + independentRecordBytes(t, f.blocks[0]) + independentRecordBytes(t, f.blocks[1])
	event3 := uint64(len(body2)+40) + independentRecordBytes(t, f.blocks[1]) + independentRecordBytes(t, f.blocks[2])
	combined := uint64(
		len(body1)+40+len(body2)+40,
	) + independentRecordBytes(
		t,
		f.blocks[0],
	) + independentRecordBytes(
		t,
		f.blocks[1],
	) + independentRecordBytes(
		t,
		f.blocks[2],
	)
	budget := combined - 1
	require.GreaterOrEqual(t, budget, event2)
	require.GreaterOrEqual(t, budget, event3)
	require.GreaterOrEqual(t, budget, uint64(len(body0)+40)+independentRecordBytes(t, f.blocks[0]))
	limits := DefaultLimits()
	limits.HistoryEvidenceBytes = budget
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	store, err := OpenWithLimits(dir, f.binding, limits)
	require.NoError(t, err)
	defer store.Close()
	p0, err := store.Prepare(ctx, ModeFirstUse, obs0, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeFirstUse, p0.StateToken, obs0, f.payload, p0.Confirmation)
	require.NoError(t, err)
	p1, err := store.Prepare(ctx, ModeAdvance, obs1, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeAdvance, p1.StateToken, obs1, f.payload, [32]byte{})
	require.NoError(t, err)
	p2, err := store.Prepare(ctx, ModeAdvance, obs2, f.payload)
	require.NoError(t, err)
	_, err = store.Accept(ctx, ModeAdvance, p2.StateToken, obs2, f.payload, [32]byte{})
	require.NoError(t, err)
	page, err := store.History(ctx, 1, 10)
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	assert.Equal(t, uint64(2), page.Events[0].Revision)
	assert.True(t, page.HasMore)
	assert.Equal(t, uint64(2), page.NextRevision)
	require.NotNil(t, page.Events[0].OldFloor)
	assert.Equal(t, f.blocks[0].Raw, findHistoryRaw(t, page, page.Events[0].OldFloor.RecordCID))
	next, err := store.History(ctx, page.NextRevision, 10)
	require.NoError(t, err)
	require.Len(t, next.Events, 1)
	assert.Equal(t, uint64(3), next.Events[0].Revision)
	assert.False(t, next.HasMore)
}

func independentRecordBytes(t *testing.T, block SnapshotBlock) uint64 {
	t.Helper()
	cid, err := publication.RecordCID(block.Raw)
	require.NoError(t, err)
	return uint64(len(block.Raw) + len(cid) + len(block.Key) + 8)
}

func testSegmentsOf(value any) []SegmentSummary {
	switch typed := value.(type) {
	case Floor:
		return typed.Segments
	case *Floor:
		return typed.Segments
	case Attempt:
		return typed.Segments
	case *Attempt:
		return typed.Segments
	case attemptCoreWire:
		segments, _ := segmentSummariesFromWire(typed.Segments)
		return segments
	case *attemptCoreWire:
		segments, _ := segmentSummariesFromWire(typed.Segments)
		return segments
	case AcceptedMaterial:
		summaries := make([]SegmentSummary, 0, len(typed.Segments))
		for _, segment := range typed.Segments {
			summaries = append(summaries, segment.Summary)
		}
		return summaries
	case *AcceptedMaterial:
		return testSegmentsOf(*typed)
	case []SegmentSummary:
		return typed
	case SegmentSummary:
		return []SegmentSummary{typed}
	case *SegmentSummary:
		return []SegmentSummary{*typed}
	}
	return nil
}

func testBlobCID(value any) []byte {
	for _, summary := range testSegmentsOf(value) {
		if summary.Form == PayloadFormPacked {
			return summary.BlobCID
		}
	}
	return nil
}

func testBlobSize(value any) uint64 {
	for _, summary := range testSegmentsOf(value) {
		if summary.Form == PayloadFormPacked {
			return summary.BlobSize
		}
	}
	return 0
}

func testFileSet(value any) *FileSetPayload {
	for _, summary := range testSegmentsOf(value) {
		if summary.Form == PayloadFormFileSet {
			return &FileSetPayload{Entries: summary.Entries}
		}
	}
	return nil
}

func fileSetEntries(value any) []PayloadEntryReference {
	fileSet := testFileSet(value)
	if fileSet == nil {
		return nil
	}
	return fileSet.Entries
}

func acceptedPayload(value any) []byte {
	switch material := value.(type) {
	case AcceptedMaterial:
		for _, segment := range material.Segments {
			if segment.Summary.Form == PayloadFormPacked {
				return segment.Blob
			}
		}
	case *AcceptedMaterial:
		return acceptedPayload(*material)
	case CandidateInput:
		return candidatePackedPayload(material)
	case *CandidateInput:
		return candidatePackedPayload(*material)
	case UploadMaterial:
		for index, summary := range material.Segments {
			if summary.Form == PayloadFormPacked && index < len(material.Payloads) {
				return material.Payloads[index]
			}
		}
	case CandidateMaterial:
		for index, summary := range material.Segments {
			if summary.Form == PayloadFormPacked && index < len(material.Payloads) {
				return material.Payloads[index]
			}
		}
	}
	return nil
}

func acceptedEntries(value any) []AcceptedMaterialEntry {
	entries := make([]AcceptedMaterialEntry, 0)
	material, ok := value.(AcceptedMaterial)
	if !ok {
		if pointer, pointerOK := value.(*AcceptedMaterial); pointerOK {
			material, ok = *pointer, true
		}
	}
	if !ok {
		return entries
	}
	for _, segment := range material.Segments {
		entries = append(entries, segment.Entries...)
	}
	return entries
}

func testBlob(value any) publication.BlobReference {
	switch typed := value.(type) {
	case publication.SnapshotRecord:
		blob, _ := typed.SegmentBlob()
		return blob
	case *publication.SnapshotRecord:
		return testBlob(*typed)
	case CandidateInput:
		for _, segment := range typed.Segments {
			if segment.Form == PayloadFormPacked && segment.Blob != nil {
				return *segment.Blob
			}
		}
	case *CandidateInput:
		return testBlob(*typed)
	}
	return publication.BlobReference{}
}

func materialBlob(value CandidateMaterial) publication.BlobReference {
	for index, summary := range value.Segments {
		if summary.Form == PayloadFormPacked && index < len(value.Payloads) {
			return publication.BlobReference{
				CID: summary.BlobCID, Size: summary.BlobSize, MIMEType: publication.SnapshotBlobMIMEType,
			}
		}
	}
	return publication.BlobReference{}
}

func testUploadBlob(value UploadMaterial) publication.BlobReference {
	for index, summary := range value.Segments {
		if summary.Form == PayloadFormPacked && index < len(value.Payloads) {
			return publication.BlobReference{
				CID: summary.BlobCID, Size: summary.BlobSize, MIMEType: publication.SnapshotBlobMIMEType,
			}
		}
	}
	return publication.BlobReference{}
}

func uploadPayload(value UploadMaterial) []byte {
	for index, summary := range value.Segments {
		if summary.Form == PayloadFormPacked && index < len(value.Payloads) {
			return value.Payloads[index]
		}
	}
	return nil
}

func recordEntriesOf(record publication.SnapshotRecord) []publication.SnapshotEntry {
	entries, _ := record.SegmentEntries()
	return entries
}

func b8Count(t *testing.T, ctx context.Context, q queryer, query string, args ...any) int64 {
	t.Helper()
	var count int64
	require.NoError(t, q.QueryRowContext(ctx, query, args...).Scan(&count))
	return count
}

func b8IncomingRows(t *testing.T, ctx context.Context, q queryer) [][]any {
	t.Helper()
	rows, err := q.QueryContext(
		ctx,
		"SELECT accepted_revision,record_cid,segments FROM accepted_material_refs ORDER BY accepted_revision",
	)
	require.NoError(t, err)
	defer func() { assert.NoError(t, rows.Close()) }()
	var result [][]any
	for rows.Next() {
		var revision int64
		var recordCID, encoded []byte
		require.NoError(t, rows.Scan(&revision, &recordCID, &encoded))
		summaries, err := decodeSegmentSummaries(encoded)
		require.NoError(t, err)
		var blobCID []byte
		for _, summary := range summaries {
			if summary.Form == PayloadFormPacked {
				blobCID = summary.BlobCID
			}
		}
		result = append(result, []any{revision, bytes.Clone(recordCID), bytes.Clone(blobCID)})
	}
	require.NoError(t, rows.Err())
	return result
}

func requireIncomingMaterialRowsAbsent(t *testing.T, ctx context.Context, store *Store) {
	t.Helper()
	require.Zero(t, b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_material_refs"))
}

func requireIncomingMaterialLoadAbsent(t *testing.T, ctx context.Context, store *Store) {
	t.Helper()
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.False(t, present)
	require.Equal(t, Floor{}, floor)
}

func requireIncomingMaterialPublication(t *testing.T, ctx context.Context, store *Store, _ fixture, floor Floor) {
	t.Helper()
	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, floor.RecordCID, loaded.RecordCID)
}

func incomingMaterialFirstUse(t *testing.T, store *Store, f fixture) Floor {
	t.Helper()
	ctx := context.Background()
	observation := f.observation(1)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	floor, err := store.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.NoError(t, err)
	return floor
}

func incomingCustodyPlaceOrphan(t *testing.T, directory string, payload []byte) string {
	t.Helper()
	name := payloadBasename(payload)
	payloadDirectory := filepath.Join(directory, payloadDirectoryName)
	require.NoError(t, os.MkdirAll(payloadDirectory, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(payloadDirectory, name), payload, 0o600))
	return name
}

func mustPayloadRawCID(t *testing.T, payload []byte) []byte {
	t.Helper()
	cidValue, err := publication.RawPayloadCID(payload)
	require.NoError(t, err)
	return cidValue
}

func (f fileSetAttemptFixture) recordSegments() []publication.SnapshotSegment {
	record, err := publication.DecodeSnapshot(f.raw)
	if err != nil {
		return nil
	}
	return record.Segments
}

func candidatePackedPayload(candidate CandidateInput) []byte {
	for index, segment := range candidate.Segments {
		if segment.Form == PayloadFormPacked && index < len(candidate.Payloads) {
			return candidate.Payloads[index]
		}
	}
	return nil
}

func inspectionDirectoryEntries(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		info, err := entry.Info()
		require.NoError(t, err)
		names = append(names, fmt.Sprintf("%s=%d", entry.Name(), info.Size()))
	}
	return names
}

func inspectionFileDigest(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return sha256.Sum256(data)
}

func newInspectionStore(t *testing.T, backend Backend) (fixture, string, Floor) {
	t.Helper()
	f := newFixture(t, backend)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	observation := f.observation(1)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	floor, err := store.Accept(
		context.Background(),
		ModeFirstUse,
		proposal.StateToken,
		observation,
		f.payload,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	return f, directory, floor
}

func TestInspectDirectoryGuardsPrecedeStoreDecision(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	private := filepath.Join(t.TempDir(), "private")
	require.NoError(t, os.Mkdir(private, 0o700))
	openDirectory := filepath.Join(t.TempDir(), "open")
	require.NoError(t, os.Mkdir(openDirectory, 0o755))
	linkParent := t.TempDir()
	require.NoError(t, os.Symlink(private, filepath.Join(linkParent, "link")))
	missing := filepath.Join(t.TempDir(), "missing")
	tests := []struct {
		name      string
		directory string
		class     error
		reason    Reason
	}{
		{name: "missing directory", directory: missing, class: ErrSchema, reason: ReasonPositionAbsent},
		{name: "non-private directory", directory: openDirectory, class: ErrStorage, reason: ReasonIO},
		{
			name:      "symlinked directory",
			directory: filepath.Join(linkParent, "link"),
			class:     ErrStorage,
			reason:    ReasonIO,
		},
		{name: "relative directory", directory: "relative/publication", class: ErrInvalid, reason: ReasonBinding},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			inspection, err := Inspect(context.Background(), test.directory, f.binding)
			requireErrorMetadata(t, err, test.class, StageInspect, test.reason)
			assert.Equal(t, Inspection{}, inspection)
		})
	}
	assert.Empty(t, inspectionDirectoryEntries(t, private), "guard must not create a store in a private directory")
	assert.Empty(
		t,
		inspectionDirectoryEntries(t, openDirectory),
		"guard must not create a store in a non-private directory",
	)
	_, err := os.Lstat(missing)
	assert.ErrorIs(t, err, os.ErrNotExist, "guard must not create the missing directory")
}

func TestInspectRefusesAbsentStoreWithoutCreatingIt(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	inspection, err := Inspect(context.Background(), directory, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonPositionAbsent)
	assert.Equal(t, Inspection{}, inspection)
	assert.Empty(t, inspectionDirectoryEntries(t, directory), "inspection created store files")
}

func TestInspectRefusesMissingDirectoryAsAbsentWithoutCreatingIt(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	parent := t.TempDir()
	directory := filepath.Join(parent, "publication-state")
	inspection, err := Inspect(context.Background(), directory, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonPositionAbsent)
	assert.Equal(t, Inspection{}, inspection)
	_, statErr := os.Lstat(directory)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "inspection created the store directory")
}

func TestInspectRefusesZeroByteDatabaseWithoutCreatingStore(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	databasePath := filepath.Join(directory, "publication.db")
	require.NoError(t, os.WriteFile(databasePath, nil, 0o600))
	inspection, err := Inspect(context.Background(), directory, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonPositionAbsent)
	assert.Equal(t, Inspection{}, inspection)
	info, err := os.Stat(databasePath)
	require.NoError(t, err)
	assert.Zero(t, info.Size(), "inspection wrote to the zero-byte database")
	assert.Equal(
		t,
		[]string{"publication.db=0"},
		inspectionDirectoryEntries(t, directory),
		"inspection created sidecars",
	)
}

func TestInspectRefusesUncheckpointedWAL(t *testing.T) {
	f, directory, floor := newInspectionStore(t, BackendPublicRepo)
	databasePath := filepath.Join(directory, "publication.db")
	walPath := databasePath + "-wal"
	require.NoError(t, os.WriteFile(walPath, []byte("uncheckpointed frames canary"), 0o600))
	before := inspectionDirectoryEntries(t, directory)
	databaseDigest := inspectionFileDigest(t, databasePath)
	walDigest := inspectionFileDigest(t, walPath)
	inspection, err := Inspect(context.Background(), directory, f.binding)
	requireErrorMetadata(t, err, ErrStorage, StageInspect, ReasonIO)
	assert.Equal(t, Inspection{}, inspection)
	assert.NotEqual(t, Floor{}, floor)
	assert.Equal(t, before, inspectionDirectoryEntries(t, directory), "inspection changed the directory")
	assert.Equal(t, databaseDigest, inspectionFileDigest(t, databasePath), "inspection changed the database")
	assert.Equal(t, walDigest, inspectionFileDigest(t, walPath), "inspection changed the uncheckpointed WAL")
}

func TestInspectAcceptsEmptyWAL(t *testing.T) {
	f, directory, floor := newInspectionStore(t, BackendPublicRepo)
	require.NoError(t, os.WriteFile(filepath.Join(directory, "publication.db-wal"), nil, 0o600))
	inspection, err := Inspect(context.Background(), directory, f.binding)
	require.NoError(t, err)
	assert.True(t, inspection.Present)
	assert.Equal(t, floor, inspection.Floor)
	info, err := os.Stat(filepath.Join(directory, "publication.db-wal"))
	require.NoError(t, err)
	assert.Zero(t, info.Size(), "inspection wrote to the empty WAL")
}

func TestInspectReportsAbsentFloorOnRecognizedStore(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	require.NoError(t, store.Close())
	before := inspectionDirectoryEntries(t, directory)
	inspection, err := Inspect(context.Background(), directory, f.binding)
	require.NoError(t, err)
	assert.False(t, inspection.Present)
	assert.Equal(t, zeroFloor(), inspection.Floor)
	assert.Equal(t, before, inspectionDirectoryEntries(t, directory), "inspection changed the directory")
}

func TestInspectReportsAcceptedFloorWithoutMutatingDirectory(t *testing.T) {
	f, directory, floor := newInspectionStore(t, BackendPublicRepo)
	databasePath := filepath.Join(directory, "publication.db")
	before := inspectionDirectoryEntries(t, directory)
	databaseDigest := inspectionFileDigest(t, databasePath)
	var databaseInfo os.FileInfo
	databaseInfo, err := os.Stat(databasePath)
	require.NoError(t, err)

	inspection, err := Inspect(context.Background(), directory, f.binding)
	require.NoError(t, err)
	assert.True(t, inspection.Present)
	assert.Equal(t, floor, inspection.Floor)

	assert.Equal(t, before, inspectionDirectoryEntries(t, directory), "inspection changed file names or sizes")
	assert.Equal(t, databaseDigest, inspectionFileDigest(t, databasePath), "inspection changed the database bytes")
	afterInfo, err := os.Stat(databasePath)
	require.NoError(t, err)
	assert.Equal(t, databaseInfo.ModTime(), afterInfo.ModTime(), "inspection changed the database modification time")
	assert.Equal(t, databaseInfo.Mode(), afterInfo.Mode(), "inspection changed the database mode")
}

func TestInspectRefusesForeignBinding(t *testing.T) {
	f, directory, floor := newInspectionStore(t, BackendPublicRepo)
	require.NotEqual(t, [32]byte{}, f.binding.Vault)
	foreign := f.binding
	foreign.Vault[0] ^= 0xff
	inspection, err := Inspect(context.Background(), directory, foreign)
	requireErrorMetadata(t, err, ErrInvalid, StageInspect, ReasonBinding)
	assert.Equal(t, Inspection{}, inspection)
	assert.Equal(t, 1, int(floor.Revision))

	inspection, err = Inspect(context.Background(), directory, Binding{})
	requireErrorMetadata(t, err, ErrInvalid, StageInspect, ReasonBinding)
	assert.Equal(t, Inspection{}, inspection)
}

func TestInspectProbeDoesNotExcludeOtherInspectors(t *testing.T) {
	f, directory, floor := newInspectionStore(t, BackendPublicRepo)
	inspection, err := Inspect(context.Background(), directory, f.binding)
	require.NoError(t, err)
	require.True(t, inspection.Present)
	assert.Equal(t, floor, inspection.Floor)

	results := make(chan error, 8)
	for range 8 {
		go func() {
			_, inspectErr := Inspect(context.Background(), directory, f.binding)
			results <- inspectErr
		}()
	}
	for range 8 {
		assert.NoError(t, <-results, "concurrent inspections must not observe each other as a lock holder")
	}
}

func TestInspectRefusesUnsafeDatabaseFile(t *testing.T) {
	f, directory, _ := newInspectionStore(t, BackendPublicRepo)
	databasePath := filepath.Join(directory, "publication.db")
	require.NoError(t, os.Chmod(databasePath, 0o644))
	inspection, err := Inspect(context.Background(), directory, f.binding)
	requireErrorMetadata(t, err, ErrStorage, StageInspect, ReasonIO)
	assert.Equal(t, Inspection{}, inspection)
}

func TestInspectRefusesHeldWriterAndReleasesProbe(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	inspection, err := Inspect(context.Background(), directory, f.binding)
	requireErrorMetadata(t, err, ErrLocked, StageInspect, ReasonLocked)
	assert.Equal(t, Inspection{}, inspection)
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err, "inspection kept the store lock")
	require.NoError(t, reopened.Close())
}

func TestInspectRefusesForeignSchema(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	databasePath := filepath.Join(directory, "publication.db")
	foreign, err := sql.Open("sqlite", dbDSN(databasePath, false))
	require.NoError(t, err)
	_, err = foreign.Exec("CREATE TABLE foreign_state(value TEXT NOT NULL)")
	require.NoError(t, err)
	var mode string
	require.NoError(t, foreign.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode))
	require.NoError(t, foreign.Close())
	require.NoError(t, os.Chmod(databasePath, 0o600))
	before := inspectionDirectoryEntries(t, directory)
	digest := inspectionFileDigest(t, databasePath)
	inspection, err := Inspect(context.Background(), directory, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonSchema)
	assert.Equal(t, Inspection{}, inspection)
	assert.Equal(t, before, inspectionDirectoryEntries(t, directory), "inspection changed the directory")
	assert.Equal(t, digest, inspectionFileDigest(t, databasePath), "inspection changed the foreign database")
}

func TestAcceptRollbackLeavesAllRowsUnchangedAndRedactsSQLCanary(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, directory := newStore(t, f)
	defer store.Close()
	observation := f.observation(1)
	_, err := store.RecordObservation(ctx, observation)
	require.NoError(t, err)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	before := readLogicalRows(t, store.db)
	_, err = store.db.ExecContext(
		ctx,
		"CREATE TRIGGER abort_publication_event BEFORE INSERT ON accepted_events BEGIN SELECT RAISE(ABORT,'raw-canary-publication-event'); END",
	)
	require.NoError(t, err)
	result, acceptErr := store.Accept(
		ctx,
		ModeFirstUse,
		proposal.StateToken,
		observation,
		f.payload,
		proposal.Confirmation,
	)
	require.ErrorIs(t, acceptErr, ErrStorage)
	assert.Equal(t, Floor{}, result)
	assert.NotContains(t, acceptErr.Error(), "raw-canary-publication-event")
	for current := acceptErr; current != nil; current = errors.Unwrap(current) {
		assert.NotContains(t, current.Error(), "raw-canary-publication-event")
	}
	require.NoError(t, errors.Unwrap(errors.Unwrap(acceptErr)))
	after := readLogicalRows(t, store.db)
	assert.Equal(t, before, after)
	_, err = store.db.ExecContext(ctx, "DROP TRIGGER abort_publication_event")
	require.NoError(t, err)
	require.NoError(t, store.Close())
	reopened, err := Open(directory, f.binding)
	require.NoError(t, err)
	defer reopened.Close()
	floor, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present)
	assert.Equal(t, Floor{}, floor)
	_, err = reopened.Accept(ctx, ModeFirstUse, proposal.StateToken, observation, f.payload, proposal.Confirmation)
	require.NoError(t, err)
}

func TestAcceptedEventCapacityIsTerminalButReadsAndNoOpsRemainAvailable(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	limits := DefaultLimits()
	limits.AcceptedEventCount = 1
	store, _ := newStore(t, f, limits)
	defer store.Close()
	firstObs := f.observation(1)
	first := prepareFirstUse(t, store, firstObs, f.payload)
	floor, err := store.Accept(ctx, ModeFirstUse, first.StateToken, firstObs, f.payload, first.Confirmation)
	require.NoError(t, err)
	advanceObs := f.observation(2)
	advance, err := store.Prepare(ctx, ModeAdvance, advanceObs, f.payload)
	require.NoError(t, err)
	refused, err := store.Accept(ctx, ModeAdvance, advance.StateToken, advanceObs, f.payload, [32]byte{})
	require.ErrorIs(t, err, ErrLimit)
	assert.Equal(t, Floor{}, refused)
	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, floor, loaded)
	noOp, err := store.Prepare(ctx, ModeAdvance, firstObs, f.payload)
	require.NoError(t, err)
	assert.Equal(t, "same", noOp.Stop)
	accepted, err := store.Accept(ctx, ModeAdvance, noOp.StateToken, firstObs, f.payload, [32]byte{})
	require.NoError(t, err)
	assert.Equal(t, floor, accepted)
	page, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
}

var walCrashDB *sql.DB

func TestOpenWALCrashWriterHelper(t *testing.T) {
	directory := os.Getenv("PUBLICATION_STATE_WAL_CRASH_DIR")
	if directory == "" {
		return
	}
	path := filepath.Join(directory, "publication.db")
	db, err := sql.Open("sqlite", dbDSN(path, false))
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	var mode string
	require.NoError(t, db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode))
	_, err = db.Exec("PRAGMA wal_autocheckpoint=0")
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE crash_wal(value TEXT NOT NULL)")
	require.NoError(t, err)
	_, err = db.Exec("INSERT INTO crash_wal(value) VALUES('committed-in-wal')")
	require.NoError(t, err)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			require.NoError(t, os.Chmod(path+suffix, 0o600))
		}
	}
	walCrashDB = db
}

func TestOpenReadOnlyProbeSeesCommittedCrashWALWithoutMainMutation(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	command := exec.Command(os.Args[0], "-test.run=^TestOpenWALCrashWriterHelper$", "-test.count=1")
	command.Env = append(os.Environ(), "PUBLICATION_STATE_WAL_CRASH_DIR="+dir)
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
	path := filepath.Join(dir, "publication.db")
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	walInfo, err := os.Stat(path + "-wal")
	require.NoError(t, err)
	require.NotZero(t, walInfo.Size())
	_, err = Open(dir, f.binding)
	requireErrorMetadata(t, err, ErrSchema, StageOpen, ReasonSchema)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after)
	ro, err := sql.Open("sqlite", dbDSN(path, true))
	require.NoError(t, err)
	defer ro.Close()
	var value string
	require.NoError(t, ro.QueryRow("SELECT value FROM crash_wal").Scan(&value))
	assert.Equal(t, "committed-in-wal", value)
	var mode string
	require.NoError(t, ro.QueryRow("PRAGMA journal_mode").Scan(&mode))
	assert.Equal(t, "wal", mode)
}

func TestOpenProbesForeignDatabaseReadOnlyAndAcceptsEmptyWAL(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	foreignDir := t.TempDir()
	require.NoError(t, os.Chmod(foreignDir, 0o700))
	foreignPath := filepath.Join(foreignDir, "publication.db")
	db, err := sql.Open("sqlite", dbDSN(foreignPath, false))
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE foreign_rows(value TEXT NOT NULL)")
	require.NoError(t, err)
	_, err = db.Exec("INSERT INTO foreign_rows(value) VALUES('preserve-me')")
	require.NoError(t, err)
	var mode string
	require.NoError(t, db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode))
	assert.Equal(t, "delete", mode)
	require.NoError(t, db.Close())
	require.NoError(t, os.Chmod(foreignPath, 0o600))
	_, err = Open(foreignDir, f.binding)
	require.ErrorIs(t, err, ErrSchema)
	check, err := sql.Open("sqlite", dbDSN(foreignPath, false))
	require.NoError(t, err)
	var value string
	require.NoError(t, check.QueryRow("SELECT value FROM foreign_rows").Scan(&value))
	assert.Equal(t, "preserve-me", value)
	require.NoError(t, check.QueryRow("PRAGMA journal_mode").Scan(&mode))
	assert.Equal(t, "delete", mode)
	require.NoError(t, check.Close())

	walDir := t.TempDir()
	require.NoError(t, os.Chmod(walDir, 0o700))
	walPath := filepath.Join(walDir, "publication.db")
	walDB, err := sql.Open("sqlite", dbDSN(walPath, false))
	require.NoError(t, err)
	walDB.SetMaxOpenConns(1)
	require.NoError(t, walDB.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode))
	assert.Equal(t, "wal", mode)
	_, err = walDB.Exec("PRAGMA wal_autocheckpoint=0")
	require.NoError(t, err)
	_, err = walDB.Exec("CREATE TABLE committed_wal(value TEXT NOT NULL)")
	require.NoError(t, err)
	_, err = walDB.Exec("INSERT INTO committed_wal(value) VALUES('wal-preserve')")
	require.NoError(t, err)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, statErr := os.Lstat(walPath + suffix); statErr == nil {
			require.NoError(t, os.Chmod(walPath+suffix, 0o600))
		}
	}
	_, err = Open(walDir, f.binding)
	require.ErrorIs(t, err, ErrSchema)
	var walValue string
	require.NoError(t, walDB.QueryRow("SELECT value FROM committed_wal").Scan(&walValue))
	assert.Equal(t, "wal-preserve", walValue)
	require.NoError(t, walDB.QueryRow("PRAGMA journal_mode").Scan(&mode))
	assert.Equal(t, "wal", mode)
	require.NoError(t, walDB.Close())

	emptyDir := t.TempDir()
	require.NoError(t, os.Chmod(emptyDir, 0o700))
	emptyPath := filepath.Join(emptyDir, "publication.db")
	empty, err := sql.Open("sqlite", dbDSN(emptyPath, false))
	require.NoError(t, err)
	require.NoError(t, empty.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode))
	assert.Equal(t, "wal", mode)
	require.NoError(t, empty.Close())
	require.NoError(t, os.Chmod(emptyPath, 0o600))
	store, err := Open(emptyDir, f.binding)
	require.NoError(t, err)
	_, present, err := store.Load(context.Background())
	require.NoError(t, err)
	assert.False(t, present)
	require.NoError(t, store.Close())
}

func TestOpenCrossProcessLockContentionRefuses(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, directory := newStore(t, f)
	defer store.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestStoreLockSubprocess$", "-test.count=1")
	command.Env = append(os.Environ(), "PUBLICATION_STATE_LOCK_HELPER="+directory)
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
}

func TestStoreLockSubprocess(t *testing.T) {
	directory := os.Getenv("PUBLICATION_STATE_LOCK_HELPER")
	if directory == "" {
		return
	}
	f := newFixture(t, BackendPublicRepo)
	_, err := Open(directory, f.binding)
	require.ErrorIs(t, err, ErrLocked)
}

func TestOpenLockContentionRefusesWithoutWaiting(t *testing.T) {
	f := newFixture(t, BackendPublicRepo)
	store, directory := newStore(t, f)
	defer store.Close()
	_, err := Open(directory, f.binding)
	require.ErrorIs(t, err, ErrLocked)
}

func readLogicalRows(t *testing.T, q queryer) map[string]string {
	t.Helper()
	rowsByTable := map[string]string{}
	for _, table := range []string{"store_meta", "cache_records", "cache_observations", "accepted_records", "accepted_events", "active_floor"} {
		rows, err := q.QueryContext(context.Background(), "SELECT * FROM "+table+" ORDER BY 1")
		require.NoError(t, err)
		columns, err := rows.Columns()
		require.NoError(t, err)
		allRows := make([][]any, 0)
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for index := range values {
				destinations[index] = &values[index]
			}
			require.NoError(t, rows.Scan(destinations...))
			allRows = append(allRows, values)
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
		encoded, err := json.Marshal(allRows)
		require.NoError(t, err)
		rowsByTable[table] = string(encoded)
	}
	return rowsByTable
}

func TestPublicationReadAcceptedMaterialRefusesFaultedOwnedPayload(t *testing.T) {
	for _, fault := range []string{"missing", "truncated", "same-size-corruption", "unsafe-mode"} {
		t.Run(fault, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, BackendPublicRepo)
			f.appendRecord(t, 0)
			store, directory := newStore(t, f)
			defer store.Close()

			candidate := attemptCandidate(f, 0)
			require.NotEmpty(t, acceptedPayload(candidate))
			require.GreaterOrEqual(t, len(acceptedPayload(candidate)), 2)
			attempt, finalized := acceptedMaterialRevisionFinalizeGenesis(t, store, f, candidate)
			expectedFloor := cloneFloor(finalized.Floor)
			heldFloor := cloneFloor(finalized.Floor)
			heldRecord := bytes.Clone(candidate.SnapshotRecord)
			heldPayload := bytes.Clone(acceptedPayload(candidate))

			basename, err := payloadBasenameFromCID(testBlobCID(finalized.Floor))
			require.NoError(t, err)
			require.True(t, validPayloadBasename(basename))
			require.Equal(t, payloadBasename(acceptedPayload(candidate)), basename)
			payloadPath := filepath.Join(directory, payloadDirectoryName, basename)

			material, err := store.ReadAcceptedMaterial(ctx, f.binding, expectedFloor)
			require.NoError(t, err)
			require.Equal(t, expectedFloor, material.Floor)
			require.Equal(t, candidate.SnapshotRecord, material.SnapshotRecord)
			require.Equal(t, acceptedPayload(candidate), acceptedPayload(material))

			healthyFile, err := observeAcceptedMaterialPayloadFile(payloadPath, len(acceptedPayload(candidate)))
			require.NoError(t, err)
			require.True(t, healthyFile.Exists)
			require.Equal(t, acceptedPayload(candidate), healthyFile.Bytes)
			require.Equal(t, uint32(unix.S_IFREG|0o600), healthyFile.Mode&uint32(unix.S_IFMT|0o777))
			require.Equal(t, uint64(1), healthyFile.Nlink)
			healthyState := readAcceptedMaterialCustodyState(t, store, attempt.ID, candidate)
			require.Equal(t, expectedFloor, healthyState.Floor)

			var wantMaterialReason Reason
			var wantCandidateReason Reason
			switch fault {
			case "missing":
				require.NoError(t, os.Remove(payloadPath))
				wantMaterialReason = ReasonMaterialMissing
				wantCandidateReason = ReasonCandidateMissing
			case "truncated":
				require.NoError(t, os.Truncate(payloadPath, int64(len(acceptedPayload(candidate))-1)))
				wantMaterialReason = ReasonMaterialUnsafe
				wantCandidateReason = ReasonCandidateUnsafe
			case "same-size-corruption":
				changedByte := acceptedPayload(candidate)[0] ^ 0xff
				file, openErr := os.OpenFile(payloadPath, os.O_WRONLY, 0)
				require.NoError(t, openErr)
				written, writeErr := file.WriteAt([]byte{changedByte}, 0)
				syncErr := file.Sync()
				closeErr := file.Close()
				require.NoError(t, writeErr)
				require.Equal(t, 1, written)
				require.NoError(t, syncErr)
				require.NoError(t, closeErr)
				wantMaterialReason = ReasonMaterialCorrupt
				wantCandidateReason = ReasonCandidateCorrupt
			case "unsafe-mode":
				require.NoError(t, os.Chmod(payloadPath, 0o400))
				wantMaterialReason = ReasonMaterialUnsafe
				wantCandidateReason = ReasonCandidateUnsafe
			default:
				require.FailNow(t, "unexpected fault case")
			}

			faultedFile, err := observeAcceptedMaterialPayloadFile(payloadPath, len(acceptedPayload(candidate)))
			require.NoError(t, err)
			if fault == "missing" {
				require.False(t, faultedFile.Exists)
			} else {
				require.True(t, faultedFile.Exists)
				require.Equal(t, healthyFile.Device, faultedFile.Device)
				require.Equal(t, healthyFile.Inode, faultedFile.Inode)
				require.Equal(t, uint32(unix.S_IFREG), faultedFile.Mode&uint32(unix.S_IFMT))
				require.Equal(t, uint32(os.Geteuid()), faultedFile.UID)
				require.Equal(t, uint64(1), faultedFile.Nlink)
				switch fault {
				case "truncated":
					require.Equal(t, int64(len(acceptedPayload(candidate))-1), faultedFile.Size)
					require.Equal(t, acceptedPayload(candidate)[:len(acceptedPayload(candidate))-1], faultedFile.Bytes)
					require.Equal(t, uint32(0o600), faultedFile.Mode&0o777)
				case "same-size-corruption":
					wantBytes := bytes.Clone(acceptedPayload(candidate))
					wantBytes[0] = acceptedPayload(candidate)[0] ^ 0xff
					require.Equal(t, int64(len(acceptedPayload(candidate))), faultedFile.Size)
					require.NotEqual(t, acceptedPayload(candidate), faultedFile.Bytes)
					require.Equal(t, wantBytes, faultedFile.Bytes)
					require.Equal(t, uint32(0o600), faultedFile.Mode&0o777)
				case "unsafe-mode":
					require.Equal(t, int64(len(acceptedPayload(candidate))), faultedFile.Size)
					require.Equal(t, acceptedPayload(candidate), faultedFile.Bytes)
					require.Equal(t, uint32(0o400), faultedFile.Mode&0o777)
				}
			}

			material, err = store.ReadAcceptedMaterial(ctx, f.binding, expectedFloor)
			assert.Equal(t, AcceptedMaterial{}, material)
			requireErrorMetadata(t, err, ErrStorage, StageReadAcceptedMaterial, wantMaterialReason)
			afterReadFile, err := observeAcceptedMaterialPayloadFile(payloadPath, len(acceptedPayload(candidate)))
			require.NoError(t, err)
			assert.Equal(t, faultedFile, afterReadFile)

			assertAcceptedMaterialCustodyPublicState(t, store, attempt.ID, healthyState)
			assert.Equal(t, healthyState.LogicalRows, readAttemptLogicalRows(t, store))

			candidateMaterial, err := store.ReadCandidate(ctx, attempt.ID)
			assert.Equal(t, CandidateMaterial{}, candidateMaterial)
			requireErrorMetadata(t, err, ErrStorage, StageCustody, wantCandidateReason)
			afterCandidateFile, err := observeAcceptedMaterialPayloadFile(payloadPath, len(acceptedPayload(candidate)))
			require.NoError(t, err)
			assert.Equal(t, faultedFile, afterCandidateFile)
			assert.Equal(t, heldFloor, finalized.Floor)
			assert.Equal(t, expectedFloor, heldFloor)
			assert.Equal(t, heldRecord, candidate.SnapshotRecord)
			assert.Equal(t, heldPayload, acceptedPayload(candidate))
		})
	}
}

type acceptedMaterialCustodyState struct {
	Floor          Floor
	History        HistoryPage
	Attempt        Attempt
	AttemptHistory AttemptPage
	Candidate      CandidateMaterial
	LogicalRows    map[string]string
}

func readAcceptedMaterialCustodyState(
	t *testing.T,
	store *Store,
	attemptID [16]byte,
	expected CandidateInput,
) acceptedMaterialCustodyState {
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
	attemptHistory, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, attemptHistory.HasMore)
	require.Len(t, attemptHistory.Attempts, 1)
	candidate, err := store.ReadCandidate(ctx, attemptID)
	require.NoError(t, err)
	require.Equal(t, expected.SnapshotRecord, candidate.SnapshotRecord)
	require.Equal(t, acceptedPayload(expected), acceptedPayload(candidate))
	return acceptedMaterialCustodyState{
		Floor: floor, History: history, Attempt: attempt, AttemptHistory: attemptHistory,
		Candidate: candidate, LogicalRows: readAttemptLogicalRows(t, store),
	}
}

func assertAcceptedMaterialCustodyPublicState(
	t *testing.T,
	store *Store,
	attemptID [16]byte,
	expected acceptedMaterialCustodyState,
) {
	t.Helper()
	ctx := context.Background()
	floor, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, expected.Floor, floor)
	history, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.False(t, history.HasMore)
	require.Len(t, history.Events, len(expected.History.Events))
	assert.Equal(t, expected.History, history)
	attempt, err := store.LoadAttempt(ctx, attemptID)
	require.NoError(t, err)
	assert.Equal(t, expected.Attempt, attempt)
	attemptHistory, err := store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, attemptHistory.HasMore)
	require.Len(t, attemptHistory.Attempts, len(expected.AttemptHistory.Attempts))
	assert.Equal(t, expected.AttemptHistory, attemptHistory)
}

type acceptedMaterialPayloadFileState struct {
	Exists bool
	Device uint64
	Inode  uint64
	UID    uint32
	Nlink  uint64
	Mode   uint32
	Size   int64
	Bytes  []byte
}

func observeAcceptedMaterialPayloadFile(path string, maximumBytes int) (acceptedMaterialPayloadFileState, error) {
	if maximumBytes < 0 || uint64(maximumBytes) > publication.MaxBlobBytes {
		return acceptedMaterialPayloadFileState{}, errors.New("invalid fixture payload bound")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return acceptedMaterialPayloadFileState{}, nil
	}
	if err != nil {
		return acceptedMaterialPayloadFileState{}, err
	}
	var stat unix.Stat_t
	statErr := unix.Fstat(fd, &stat)
	if statErr != nil {
		_ = unix.Close(fd)
		return acceptedMaterialPayloadFileState{}, statErr
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 0 || stat.Size > int64(maximumBytes+1) {
		_ = unix.Close(fd)
		return acceptedMaterialPayloadFileState{}, errors.New("unexpected fixture payload file metadata")
	}
	buffer := make([]byte, maximumBytes+1)
	offset := 0
	var readErr error
	for offset < len(buffer) {
		count, err := unix.Pread(fd, buffer[offset:], int64(offset))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			readErr = err
			break
		}
		if count == 0 {
			break
		}
		offset += count
	}
	closeErr := unix.Close(fd)
	if readErr != nil {
		return acceptedMaterialPayloadFileState{}, readErr
	}
	if closeErr != nil {
		return acceptedMaterialPayloadFileState{}, closeErr
	}
	if int64(offset) != stat.Size {
		return acceptedMaterialPayloadFileState{}, errors.New("fixture payload changed while observed")
	}
	return acceptedMaterialPayloadFileState{
		Exists: true, Device: stat.Dev, Inode: stat.Ino, UID: stat.Uid,
		Nlink: stat.Nlink, Mode: stat.Mode, Size: stat.Size, Bytes: bytes.Clone(buffer[:offset]),
	}, nil
}

func TestPublicationReadAcceptedMaterialRemainsReadableAtAggregateCustodyByteCapacity(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	f.appendRecord(t, 1)
	require.Len(t, f.blocks, 2)

	baseCandidate := attemptCandidate(f, 0)
	successorPayload := packFixtureContent(t, acceptedPayload(baseCandidate), []byte("tiny successor payload"))
	successorCandidate := candidateWithPayload(t, attemptCandidate(f, 1), f.binding, successorPayload)
	assertAcceptedMaterialCapacitySuccessor(t, f, baseCandidate, successorCandidate)
	successorWitness := cloneAcceptedMaterialCapacityCandidate(successorCandidate)
	lowSuccessorCandidate := cloneAcceptedMaterialCapacityCandidate(successorWitness)
	positiveSuccessorCandidate := cloneAcceptedMaterialCapacityCandidate(successorWitness)
	require.Equal(t, lowSuccessorCandidate, positiveSuccessorCandidate)

	lowCustodyBytes := uint64(len(acceptedPayload(baseCandidate)))
	basePayloadBytes := uint64(len(acceptedPayload(baseCandidate)))
	successorPayloadBytes := uint64(len(acceptedPayload(successorCandidate)))
	require.Positive(t, basePayloadBytes)
	require.Positive(t, successorPayloadBytes)
	require.LessOrEqual(t, basePayloadBytes, uint64(16<<10))
	require.LessOrEqual(t, successorPayloadBytes, uint64(16<<10))
	require.LessOrEqual(t, basePayloadBytes, publication.MaxBlobBytes)
	require.LessOrEqual(t, successorPayloadBytes, publication.MaxBlobBytes)
	require.LessOrEqual(t, basePayloadBytes, lowCustodyBytes)
	require.LessOrEqual(t, successorPayloadBytes, lowCustodyBytes)
	totalPayloadBytes := basePayloadBytes + successorPayloadBytes
	require.Greater(t, totalPayloadBytes, lowCustodyBytes)
	require.LessOrEqual(t, totalPayloadBytes, DefaultAttemptLimits().CustodyBytes)
	require.NotEqual(t, acceptedPayload(baseCandidate), acceptedPayload(successorCandidate))
	require.NotEqual(t, blobForCandidate(t, baseCandidate).CID, blobForCandidate(t, successorCandidate).CID)

	lowAttemptLimits := DefaultAttemptLimits()
	lowAttemptLimits.CustodyBytes = lowCustodyBytes
	lowOptions := DefaultOpenOptions()
	lowOptions.AttemptLimits = lowAttemptLimits
	expectedLowOptions := DefaultOpenOptions()
	expectedLowOptions.AttemptLimits.CustodyBytes = lowCustodyBytes
	require.Equal(t, expectedLowOptions, lowOptions)
	require.Equal(t, DefaultLimits(), lowOptions.PositionLimits)
	require.Equal(t, DefaultAttemptLimits().ManagedObjects, lowOptions.AttemptLimits.ManagedObjects)
	require.Greater(t, lowOptions.AttemptLimits.ManagedObjects, uint32(2))

	lowDirectory := t.TempDir()
	require.NoError(t, os.Chmod(lowDirectory, 0o700))
	lowStore, err := OpenWithOptions(lowDirectory, f.binding, lowOptions)
	require.NoError(t, err)
	defer lowStore.Close()

	lowAttempt, lowFinalized := acceptedMaterialRevisionFinalizeGenesis(t, lowStore, f, baseCandidate)
	lowFloor := cloneFloor(lowFinalized.Floor)
	require.Equal(t, uint64(0), lowFloor.Sequence)
	require.Equal(t, mustRecordCID(t, baseCandidate.SnapshotRecord), lowFloor.RecordCID)
	require.Equal(t, blobForCandidate(t, baseCandidate).CID, testBlobCID(lowFloor))
	require.Equal(t, basePayloadBytes, testBlobSize(lowFloor))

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
	require.Equal(t, int64(lowCustodyBytes), lowBefore.CatalogBytes)
	require.Equal(t, int64(lowCustodyBytes), lowBefore.CatalogSize)
	require.Equal(t, int64(lowCustodyBytes), lowBefore.File.Size)
	require.Equal(t, acceptedPayload(baseCandidate), lowBefore.File.Bytes)
	require.Equal(t, int64(1), lowBefore.RetainedReferences)
	require.Zero(t, lowBefore.AttemptReferences)
	require.Zero(t, lowBefore.ActiveAttempts)
	require.Less(t, uint32(lowBefore.CatalogCount), lowOptions.AttemptLimits.ManagedObjects)
	require.Equal(t, []string{payloadBasename(acceptedPayload(baseCandidate))}, lowBefore.FileNames)

	lowPredecessorView := attemptView(f, f.observation(1), false)
	lowReview := attemptReview()
	proposal, err := lowStore.PrepareAttempt(ctx, lowSuccessorCandidate, lowPredecessorView, lowReview)
	require.Equal(t, AttemptProposal{}, proposal)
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
	require.Equal(t, lowBefore, lowAfterRefusal)

	lowMaterialAfterRefusal, err := lowStore.ReadAcceptedMaterial(ctx, f.binding, lowFloor)
	require.NoError(t, err)
	require.Equal(t, lowFloor, lowMaterialAfterRefusal.Floor)
	require.Equal(t, baseCandidate.SnapshotRecord, lowMaterialAfterRefusal.SnapshotRecord)
	require.Equal(t, acceptedPayload(baseCandidate), acceptedPayload(lowMaterialAfterRefusal))
	lowAfterRead, err := lowStore.ReadAcceptedMaterial(ctx, f.binding, lowFloor)
	require.NoError(t, err)
	require.Equal(t, lowMaterialAfterRefusal, lowAfterRead)
	lowAfterReadEvidence := readAcceptedMaterialCapacityEvidence(
		t,
		lowStore,
		lowDirectory,
		lowAttempt.ID,
		lowFloor,
		baseCandidate,
		lowAttemptLimits,
	)
	require.Equal(t, lowBefore, lowAfterReadEvidence)
	require.Equal(t, successorWitness, lowSuccessorCandidate)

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
	require.Equal(t, lowBefore, lowAfterReopen)
	require.Equal(t, successorWitness, lowSuccessorCandidate)
	require.Equal(t, lowSuccessorCandidate, positiveSuccessorCandidate)

	positiveOptions := lowOptions
	positiveOptions.AttemptLimits.CustodyBytes = totalPayloadBytes
	expectedPositiveOptions := DefaultOpenOptions()
	expectedPositiveOptions.AttemptLimits.CustodyBytes = totalPayloadBytes
	require.Equal(t, expectedPositiveOptions, positiveOptions)
	require.Equal(t, lowOptions.PositionLimits, positiveOptions.PositionLimits)
	require.Equal(t, lowOptions.AttemptLimits.ManagedObjects, positiveOptions.AttemptLimits.ManagedObjects)
	require.Equal(t, lowCustodyBytes, lowOptions.AttemptLimits.CustodyBytes)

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
	require.NotEqual(t, lowFloor.DatabaseID, positiveFloor.DatabaseID)
	positiveBefore := readAcceptedMaterialCapacityEvidence(
		t,
		positiveStore,
		positiveDirectory,
		positiveBaseAttempt.ID,
		positiveFloor,
		baseCandidate,
		positiveOptions.AttemptLimits,
	)
	require.Equal(t, positiveFloor, positiveBefore.Public.Floor)
	positivePositionLimitBytesBefore, positiveAttemptLimitBytesBefore := readAcceptedMaterialCapacityLimitBytes(
		t,
		positiveStore,
		positiveOptions.AttemptLimits,
	)

	require.Equal(t, successorWitness, positiveSuccessorCandidate)
	require.Equal(t, lowSuccessorCandidate, positiveSuccessorCandidate)
	positivePredecessorView := attemptView(f, f.observation(1), false)
	positiveReview := attemptReview()
	positiveProposal, err := positiveStore.PrepareAttempt(
		ctx,
		positiveSuccessorCandidate,
		positivePredecessorView,
		positiveReview,
	)
	require.NoError(t, err)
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
	require.Equal(t, AttemptPrepared, positiveAttempt.Lifecycle)
	require.Equal(t, OutcomeNotSubmitted, positiveAttempt.Outcome)
	require.Equal(t, successorWitness, positiveSuccessorCandidate)

	loadedFloor, present, err := positiveStore.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, positiveFloor, loadedFloor)
	positiveHistory, err := positiveStore.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Equal(t, positiveBefore.Public.History, positiveHistory)
	loadedPositiveAttempt, err := positiveStore.LoadAttempt(ctx, positiveAttempt.ID)
	require.NoError(t, err)
	require.Equal(t, AttemptPrepared, loadedPositiveAttempt.Lifecycle)
	require.Equal(t, OutcomeNotSubmitted, loadedPositiveAttempt.Outcome)
	positiveAttemptHistory, err := positiveStore.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.False(t, positiveAttemptHistory.HasMore)
	require.Len(t, positiveAttemptHistory.Attempts, 2)
	positiveCandidateMaterial, err := positiveStore.ReadCandidate(ctx, positiveAttempt.ID)
	require.NoError(t, err)
	require.Equal(t, positiveSuccessorCandidate.SnapshotRecord, positiveCandidateMaterial.SnapshotRecord)
	require.Equal(t, positiveSuccessorCandidate.HeadRecord, positiveCandidateMaterial.HeadRecord)
	require.Equal(t, acceptedPayload(positiveSuccessorCandidate), acceptedPayload(positiveCandidateMaterial))
	positivePositionLimitBytesAfter, positiveAttemptLimitBytesAfter := readAcceptedMaterialCapacityLimitBytes(
		t,
		positiveStore,
		positiveOptions.AttemptLimits,
	)
	require.Equal(t, positivePositionLimitBytesBefore, positivePositionLimitBytesAfter)
	require.Equal(t, positiveAttemptLimitBytesBefore, positiveAttemptLimitBytesAfter)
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

const incomingCommitFailureTrigger = "fail_incoming_commit"

func installIncomingCommitFailure(t *testing.T, store *Store) {
	t.Helper()
	installDeferredAttemptCommitFailure(
		t,
		store,
		"CREATE TEMP TRIGGER "+incomingCommitFailureTrigger+" AFTER UPDATE ON main.store_meta WHEN OLD.key='revision' BEGIN INSERT INTO attempt_commit_child(id) VALUES(201); END",
	)
}

func removeIncomingCommitFailure(t *testing.T, store *Store) {
	t.Helper()
	removeDeferredAttemptCommitFailure(t, store, incomingCommitFailureTrigger)
}

func countIncomingCommits(t *testing.T, store *Store) *int {
	t.Helper()
	original := store.commitTransaction
	count := new(int)
	t.Cleanup(func() { store.commitTransaction = original })
	store.commitTransaction = func(tx *sql.Tx) error {
		*count++
		return original(tx)
	}
	return count
}

func TestAcceptMaterialCommitSucceededThenErrorReconcilesWithoutReopen(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	observation := f.observation(1)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	originalCommit := store.commitTransaction
	t.Cleanup(func() { store.commitTransaction = originalCommit })
	commits := 0
	store.commitTransaction = func(tx *sql.Tx) error {
		commits++
		return commitThenReturnError(tx)
	}

	floor, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		proposal.StateToken,
		observation,
		f.payload,
		proposal.Confirmation,
	)
	assert.Equal(t, Floor{}, floor)
	requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonCommitUnknown)
	assert.Equal(t, 1, commits)
	assert.True(t, store.needsReadback)

	fenced, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		proposal.StateToken,
		observation,
		f.payload,
		proposal.Confirmation,
	)
	assert.Equal(t, Floor{}, fenced)
	requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonCommitUnknown)
	assert.Equal(t, 1, commits)

	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, uint64(1), loaded.Revision)
	assert.False(t, store.needsReadback)
	references := b8IncomingRows(t, ctx, store.db)
	require.Len(t, references, 1)
	assert.Equal(t, []any{int64(loaded.Revision), loaded.RecordCID, testBlobCID(loaded)}, references[0])
	material, err := store.ReadAcceptedMaterial(ctx, f.binding, loaded)
	require.NoError(t, err)
	assert.Equal(t, loaded, material.Floor)
	assert.Equal(t, f.blocks[0].Raw, material.SnapshotRecord)
	assert.Equal(t, f.payload, acceptedPayload(material))

	store.commitTransaction = func(tx *sql.Tx) error {
		commits++
		return tx.Commit()
	}
	advance, err := store.Prepare(ctx, ModeAdvance, observation, f.payload)
	require.NoError(t, err)
	assert.Equal(t, "same", advance.Stop)
	rowsBefore := readAttemptLogicalRows(t, store)
	noOp, err := store.AcceptMaterial(ctx, ModeAdvance, advance.StateToken, observation, f.payload, [32]byte{})
	require.NoError(t, err)
	assert.Equal(t, loaded, noOp)
	assert.Equal(t, rowsBefore, readAttemptLogicalRows(t, store))
	assert.Equal(t, references, b8IncomingRows(t, ctx, store.db))
	assert.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM accepted_events"))
	assert.Equal(t, int64(1), b8Count(t, ctx, store.db, "SELECT COUNT(*) FROM payload_objects"))
}

func TestAcceptMaterialCommitFailedWithoutCommitReconcilesWithoutReopen(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	f.appendRecord(t, 0)
	store, _ := newStore(t, f)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	observation := f.observation(1)
	proposal := prepareFirstUse(t, store, observation, f.payload)
	commits := countIncomingCommits(t, store)
	installIncomingCommitFailure(t, store)

	floor, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		proposal.StateToken,
		observation,
		f.payload,
		proposal.Confirmation,
	)
	assert.Equal(t, Floor{}, floor)
	requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonCommitUnknown)
	assert.Equal(t, 1, *commits)
	assert.True(t, store.needsReadback)
	requireIncomingMaterialRowsAbsent(t, ctx, store)

	removeIncomingCommitFailure(t, store)
	probe, err := store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		proposal.StateToken,
		observation,
		f.payload,
		proposal.Confirmation,
	)
	assert.Equal(t, Floor{}, probe)
	requireErrorMetadata(t, err, ErrStorage, StageAcceptMaterial, ReasonCommitUnknown)
	assert.Equal(t, 1, *commits)
	assert.True(t, store.needsReadback)
	requireIncomingMaterialRowsAbsent(t, ctx, store)

	requireIncomingMaterialLoadAbsent(t, ctx, store)
	assert.False(t, store.needsReadback)
	floor, err = store.AcceptMaterial(
		ctx,
		ModeFirstUse,
		proposal.StateToken,
		observation,
		f.payload,
		proposal.Confirmation,
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), floor.Revision)
	assert.Equal(t, 2, *commits)
	requireIncomingMaterialPublication(t, ctx, store, f, floor)
}

func TestMultiLinkForkReplacementHistorySurvivesReopenAndContinues(t *testing.T) {
	for _, links := range []uint64{2, 3} {
		t.Run(string(rune('0'+links))+"-links", func(t *testing.T) {
			ctx := context.Background()
			original := newFixture(t, BackendPublicRepo)
			original.appendRecord(t, 0)
			store, directory := newStore(t, original)
			initial := original.observation(1)
			first := prepareFirstUse(t, store, initial, original.payload)
			oldFloor, err := store.Accept(
				ctx,
				ModeFirstUse,
				first.StateToken,
				initial,
				original.payload,
				first.Confirmation,
			)
			require.NoError(t, err)
			fork := newFixture(t, BackendPublicRepo)
			fork.appendRecord(t, 0)
			root, err := publication.DecodeSnapshot(fork.blocks[0].Raw)
			require.NoError(t, err)
			root.PublicationID[0] = 0x5a
			fork.blocks[0].Raw, err = publication.EncodeSnapshot(root)
			require.NoError(t, err)
			for sequence := uint64(1); sequence <= links+1; sequence++ {
				fork.appendRecord(t, sequence)
			}
			candidate := fork.observation(int(links + 1))
			proposal, err := store.Prepare(ctx, ModeReplaceFloor, candidate, fork.payload)
			require.NoError(t, err)
			assert.Equal(t, ReasonFork, proposal.Reason)
			assert.Len(t, proposal.Trace, int(links))
			accepted, err := store.Accept(
				ctx,
				ModeReplaceFloor,
				proposal.StateToken,
				candidate,
				fork.payload,
				proposal.Confirmation,
			)
			require.NoError(t, err)
			assert.Equal(t, uint64(2), accepted.Generation)
			loaded, present, err := store.Load(ctx)
			require.NoError(t, err)
			require.True(t, present)
			assert.Equal(t, accepted, loaded)
			page, err := store.History(ctx, 0, 20)
			require.NoError(t, err)
			require.Len(t, page.Events, 2)
			require.NotNil(t, page.Events[1].OldFloor)
			assert.Equal(t, oldFloor, *page.Events[1].OldFloor)
			assert.Equal(t, candidate.SuppliedContext, page.Events[1].NewFloor.SuppliedContext)
			for index, ref := range page.Events[1].Trace {
				require.Equal(t, fork.blocks[links-uint64(index)].Key, ref.Key)
				require.Equal(t, fork.blocks[links-uint64(index)].Raw, findHistoryRaw(t, page, ref.CID))
			}
			require.NoError(t, store.Close())
			reopened, err := Open(directory, original.binding)
			require.NoError(t, err)
			defer reopened.Close()
			persisted, present, err := reopened.Load(ctx)
			require.NoError(t, err)
			require.True(t, present)
			assert.Equal(t, accepted, persisted)
			continued := fork.observation(int(links + 2))
			advance, err := reopened.Prepare(ctx, ModeAdvance, continued, fork.payload)
			require.NoError(t, err)
			assert.Equal(t, "joined", advance.Stop)
			continuedFloor, err := reopened.Accept(
				ctx,
				ModeAdvance,
				advance.StateToken,
				continued,
				fork.payload,
				[32]byte{},
			)
			require.NoError(t, err)
			assert.Equal(t, accepted.Revision+1, continuedFloor.Revision)
		})
	}
}

func TestCachedBridgeUsesResolvedLineageLimitAcrossReopen(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	for sequence := range uint64(4) {
		f.appendRecord(t, sequence)
	}
	limits := DefaultLimits()
	limits.SuppliedSnapshotCount = 1
	limits.MaxLineageLinks = 2
	store, directory := newStore(t, f, limits)
	initial := f.observation(1)
	first := prepareFirstUse(t, store, initial, f.payload)
	_, err := store.Accept(ctx, ModeFirstUse, first.StateToken, initial, f.payload, first.Confirmation)
	require.NoError(t, err)
	bridge := f.observation(2)
	bridge.Snapshots = bridge.Snapshots[1:]
	_, err = store.RecordObservation(ctx, bridge)
	require.NoError(t, err)
	candidate := f.observation(3)
	candidate.Snapshots = candidate.Snapshots[2:]
	proposal, err := store.Prepare(ctx, ModeAdvance, candidate, f.payload)
	require.NoError(t, err)
	assert.Equal(t, "joined", proposal.Stop)
	require.Len(t, proposal.Trace, 2)
	floor, err := store.Accept(ctx, ModeAdvance, proposal.StateToken, candidate, f.payload, [32]byte{})
	require.NoError(t, err)
	loaded, present, err := store.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, floor, loaded)
	page, err := store.History(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, page.Events, 2)
	for _, ref := range page.Events[1].Trace {
		assert.NotEmpty(t, findHistoryRaw(t, page, ref.CID))
	}
	require.NoError(t, store.Close())
	reopened, err := OpenWithLimits(directory, f.binding, limits)
	require.NoError(t, err)
	defer reopened.Close()
	persisted, present, err := reopened.Load(ctx)
	require.NoError(t, err)
	require.True(t, present)
	assert.Equal(t, floor, persisted)
	continued := f.observation(4)
	continued.Snapshots = continued.Snapshots[3:]
	advance, err := reopened.Prepare(ctx, ModeAdvance, continued, f.payload)
	require.NoError(t, err)
	assert.Equal(t, "joined", advance.Stop)
	_, err = reopened.Accept(ctx, ModeAdvance, advance.StateToken, continued, f.payload, [32]byte{})
	require.NoError(t, err)
}

func findHistoryRaw(t *testing.T, page HistoryPage, cid []byte) []byte {
	t.Helper()
	for _, record := range page.Records {
		if bytes.Equal(record.Reference.CID, cid) {
			return record.Raw
		}
	}
	require.Fail(t, "history page omitted a referenced raw record")
	return nil
}

func TestMatchingCIDMalformedPayloadCannotProduceProposalOrFloor(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, BackendPublicRepo)
	malformed := []byte{0xa0, 0x01, 0x02}
	blobCID, err := publication.RawPayloadCID(malformed)
	require.NoError(t, err)
	record := publication.SnapshotRecord{
		SchemaVersion:  publication.SchemaVersion,
		Vault:          f.binding.Vault,
		PublicationSeq: 0,
		Parent:         []byte{},
		Segments: []publication.SnapshotSegment{
			{Target: fixturePackedTarget(), Form: publication.SegmentFormPacked, Blob: publication.BlobReference{
				CID:      blobCID,
				Size:     uint64(len(malformed)),
				MIMEType: publication.SnapshotBlobMIMEType,
			}},
		},
	}
	record.PublicationID[15] = 0x71
	recordRaw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	recordCID, err := publication.RecordCID(recordRaw)
	require.NoError(t, err)
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          f.binding.Vault,
			PublicationSeq: 0,
			SnapshotCID:    recordCID,
		},
	)
	require.NoError(t, err)
	observation := Observation{
		Origin: f.binding,
		SuppliedContext: SuppliedContext{
			RepositoryRevision: "malformed-payload-revision",
			RepositoryDigest:   []byte{1, 2, 3},
		},
		Head:      head,
		Snapshots: []SnapshotBlock{{Key: "0000000000000000", Raw: recordRaw}},
	}
	store, _ := newStore(t, f)
	defer store.Close()
	_, err = store.RecordObservation(ctx, observation)
	require.NoError(t, err)
	proposal, err := store.Prepare(ctx, ModeFirstUse, observation, malformed)
	require.Error(t, err)
	assert.Equal(t, Proposal{}, proposal)
	_, present, loadErr := store.Load(ctx)
	require.NoError(t, loadErr)
	assert.False(t, present)
}
