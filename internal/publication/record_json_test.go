package publication

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	recordJSONBlobCID     = "bafkreieqc5p7wksheg3xlum7o2zxo3wwsurxud747kalpuokgaeefluyvm"
	recordJSONParentCID   = "bafyreihy6ke4ij3sgd6pl7jzf2osqzst22i4773bcnvq7wnkkueafy76ha"
	recordJSONSnapshotCID = "bafyreiahc4lmoti3pp35aihxohxsvtlvaibiu7m6sayyvupueagraefn44"
	recordJSONHeadCID     = "bafyreicp44qnlfnblupivdycknb72wpkmi47y2fi3ai2bznsttdgfkudum"
	recordJSONGoldenPubID = "oKGio6SlpqeoqaqrrK2urw"
)

func TestRecordToJSONFixedWireVectors(t *testing.T) {
	blobCID, err := cid.Decode(recordJSONBlobCID)
	require.NoError(t, err)
	parentCID, err := cid.Decode(recordJSONParentCID)
	require.NoError(t, err)
	snapshot := SnapshotRecord{
		SchemaVersion:  SchemaVersion,
		Vault:          fixtureVault(),
		PublicationID:  fixturePublicationID(),
		PublicationSeq: 7,
		Parent:         parentCID.Bytes(),
		Segments: []SnapshotSegment{{
			Target: fixturePackedTarget(), Form: SegmentFormPacked,
			Blob: BlobReference{
				CID:      blobCID.Bytes(),
				Size:     uint64(len("golden publication payload")),
				MIMEType: SnapshotBlobMIMEType,
			},
		}},
	}
	snapshotCBOR, err := EncodeSnapshot(snapshot)
	require.NoError(t, err)
	encoded, err := RecordToJSON(snapshotCBOR)
	require.NoError(t, err)
	assert.JSONEq(
		t,
		`{"$type":"systems.lamb.dottie.vaultSnapshotV2","parent":{"$bytes":"AXESIPjyicQncjD89f05Lp0oZlPWkc//YRNrD9mqVQgC4/44"},"publicationId":{"$bytes":"oKGio6SlpqeoqaqrrK2urw"},"publicationSeq":7,"schemaVersion":2,"segments":[{"blob":{"$type":"blob","ref":{"$link":"bafkreieqc5p7wksheg3xlum7o2zxo3wwsurxud747kalpuokgaeefluyvm"},"mimeType":"application/x-tar","size":26},"form":"packed","target":{"id":"files","root":{"base":"home","kind":"directory","path":"dotfiles"},"source":"files","source_version":1}}],"vault":{"$bytes":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"}}`,
		string(encoded),
	)
	assertRecordJSONSDKRoundTrip(t, snapshotCBOR, encoded, recordJSONSnapshotCID)

	genesis := snapshot
	genesis.PublicationSeq = 0
	genesis.Parent = nil
	genesisCBOR, err := EncodeSnapshot(genesis)
	require.NoError(t, err)
	genesisJSON, err := RecordToJSON(genesisCBOR)
	require.NoError(t, err)
	assert.JSONEq(
		t,
		`{"$type":"systems.lamb.dottie.vaultSnapshotV2","parent":{"$bytes":""},"publicationId":{"$bytes":"oKGio6SlpqeoqaqrrK2urw"},"publicationSeq":0,"schemaVersion":2,"segments":[{"blob":{"$type":"blob","ref":{"$link":"bafkreieqc5p7wksheg3xlum7o2zxo3wwsurxud747kalpuokgaeefluyvm"},"mimeType":"application/x-tar","size":26},"form":"packed","target":{"id":"files","root":{"base":"home","kind":"directory","path":"dotfiles"},"source":"files","source_version":1}}],"vault":{"$bytes":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"}}`,
		string(genesisJSON),
	)
	assertRecordJSONSDKRoundTrip(t, genesisCBOR, genesisJSON, "")

	snapshotCID, err := cid.Decode(recordJSONSnapshotCID)
	require.NoError(t, err)
	head := HeadRecord{
		SchemaVersion:  SchemaVersion,
		Vault:          snapshot.Vault,
		PublicationSeq: snapshot.PublicationSeq,
		SnapshotCID:    snapshotCID.Bytes(),
	}
	headCBOR, err := EncodeHead(head)
	require.NoError(t, err)
	headJSON, err := RecordToJSON(headCBOR)
	require.NoError(t, err)
	assert.JSONEq(
		t,
		`{"$type":"systems.lamb.dottie.vaultHeadV2","publicationSeq":7,"schemaVersion":2,"snapshotCid":{"$bytes":"AXESIAcXFsdNG3v30CD3ce8qzXUCAop9npAxitH0IA0QEK3n"},"vault":{"$bytes":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"}}`,
		string(headJSON),
	)
	assertRecordJSONSDKRoundTrip(t, headCBOR, headJSON, recordJSONHeadCID)
}

func TestRecordToJSONMaximumAcceptedValuesFitBounds(t *testing.T) {
	blobCID, err := cid.Decode(recordJSONBlobCID)
	require.NoError(t, err)
	parentCID, err := cid.Decode(recordJSONParentCID)
	require.NoError(t, err)
	snapshot := SnapshotRecord{
		SchemaVersion:  SchemaVersion,
		Vault:          fixtureVault(),
		PublicationID:  fixturePublicationID(),
		PublicationSeq: MaxSequence,
		Parent:         parentCID.Bytes(),
		Segments: []SnapshotSegment{{
			Target: fixturePackedTarget(), Form: SegmentFormPacked,
			Blob: BlobReference{CID: blobCID.Bytes(), Size: MaxBlobBytes, MIMEType: SnapshotBlobMIMEType},
		}},
	}
	snapshotCBOR, err := EncodeSnapshot(snapshot)
	require.NoError(t, err)
	snapshotJSON, err := RecordToJSON(snapshotCBOR)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(snapshotJSON), maxRecordJSONBytes)
	assertRecordJSONSDKRoundTrip(t, snapshotCBOR, snapshotJSON, "")
	object, err := atdata.UnmarshalJSON(snapshotJSON)
	require.NoError(t, err)
	assert.Equal(t, int64(MaxSequence), object["publicationSeq"])
	segments, ok := object["segments"].([]any)
	require.True(t, ok)
	require.Len(t, segments, 1)
	segment, ok := segments[0].(map[string]any)
	require.True(t, ok)
	blob, ok := segment["blob"].(atdata.Blob)
	require.True(t, ok)
	assert.Equal(t, int64(MaxBlobBytes), blob.Size)

	snapshotCID, err := RecordCID(snapshotCBOR)
	require.NoError(t, err)
	headCBOR, err := EncodeHead(HeadRecord{
		SchemaVersion:  SchemaVersion,
		Vault:          fixtureVault(),
		PublicationSeq: MaxSequence,
		SnapshotCID:    snapshotCID,
	})
	require.NoError(t, err)
	headJSON, err := RecordToJSON(headCBOR)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(headJSON), maxRecordJSONBytes)
	assertRecordJSONSDKRoundTrip(t, headCBOR, headJSON, "")
	object, err = atdata.UnmarshalJSON(headJSON)
	require.NoError(t, err)
	assert.Equal(t, int64(MaxSequence), object["publicationSeq"])
}

func TestRecordToJSONRejectsInvalidInputAndPreservesValidationErrors(t *testing.T) {
	valid, err := EncodeSnapshot(fixtureSnapshotValue(t))
	require.NoError(t, err)
	unsupported, err := atdata.MarshalCBOR(map[string]any{"$type": "systems.lamb.dottie.vaultSnapshot"})
	require.NoError(t, err)
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{name: "empty", data: nil, want: ErrInvalidRecord},
		{name: "invalid cbor", data: []byte{0xff}, want: ErrInvalidRecord},
		{name: "noncanonical", data: append(bytes.Clone(valid), 0x00), want: ErrNonCanonical},
		{name: "unsupported collection", data: unsupported, want: ErrInvalidRecord},
		{name: "oversized cbor", data: make([]byte, MaxRecordBytes+1), want: ErrInvalidRecord},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := RecordToJSON(test.data)
			require.Nil(t, encoded)
			require.ErrorIs(t, err, test.want)
			assert.NotErrorIs(t, err, ErrRecordJSON)
		})
	}
}

func TestRecordToJSONSelfCheckRejectsEmittedCorruption(t *testing.T) {
	blobCID, err := cid.Decode(recordJSONBlobCID)
	require.NoError(t, err)
	parentCID, err := cid.Decode(recordJSONParentCID)
	require.NoError(t, err)
	snapshot := SnapshotRecord{
		SchemaVersion:  SchemaVersion,
		Vault:          fixtureVault(),
		PublicationID:  fixturePublicationID(),
		PublicationSeq: 7,
		Parent:         parentCID.Bytes(),
		Segments: []SnapshotSegment{{
			Target: fixturePackedTarget(), Form: SegmentFormPacked,
			Blob: BlobReference{
				CID:      blobCID.Bytes(),
				Size:     uint64(len("golden publication payload")),
				MIMEType: SnapshotBlobMIMEType,
			},
		}},
	}
	snapshotCBOR, err := EncodeSnapshot(snapshot)
	require.NoError(t, err)

	wrongParent := func(value any) ([]byte, error) {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		return bytes.Replace(encoded, []byte(`"parent":{"$bytes":"`), []byte(`"parent":{"$link":"`), 1), nil
	}
	encoded, err := recordToJSONWithEncoder(snapshotCBOR, wrongParent)
	require.Nil(t, encoded)
	requireRecordJSONViolation(t, err, "reconstruction")

	genesis := snapshot
	genesis.PublicationSeq = 0
	genesis.Parent = nil
	genesisCBOR, err := EncodeSnapshot(genesis)
	require.NoError(t, err)
	nullParent := func(value any) ([]byte, error) {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		return bytes.Replace(encoded, []byte(`"parent":{"$bytes":""}`), []byte(`"parent":null`), 1), nil
	}
	encoded, err = recordToJSONWithEncoder(genesisCBOR, nullParent)
	require.Nil(t, encoded)
	requireRecordJSONViolation(t, err, "reconstruction")

	changedID := snapshot.PublicationID
	changedID[0] ^= 0x80
	changedIDText := base64.RawStdEncoding.EncodeToString(changedID[:])
	changedPublication := func(value any) ([]byte, error) {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		return bytes.Replace(encoded, []byte(recordJSONGoldenPubID), []byte(changedIDText), 1), nil
	}
	encoded, err = recordToJSONWithEncoder(snapshotCBOR, changedPublication)
	require.Nil(t, encoded)
	requireRecordJSONViolation(t, err, "cid_mismatch")

	alternate := snapshot
	alternate.PublicationID[0] ^= 0x80
	alternateCBOR, err := EncodeSnapshot(alternate)
	require.NoError(t, err)
	alternateJSON, err := RecordToJSON(alternateCBOR)
	require.NoError(t, err)
	assert.NotEmpty(t, alternateJSON)
	originalCID, err := RecordCID(snapshotCBOR)
	require.NoError(t, err)
	alternateCID, err := RecordCID(alternateCBOR)
	require.NoError(t, err)
	assert.NotEqual(t, originalCID, alternateCID)
	assert.NotEqual(t, snapshotCBOR, alternateCBOR)
}

func TestRecordToJSONClosedErrorsDoNotExposeEncoderOrParserText(t *testing.T) {
	valid, err := EncodeSnapshot(fixtureSnapshotValue(t))
	require.NoError(t, err)

	encoded, err := recordToJSONWithEncoder(valid, func(any) ([]byte, error) {
		return nil, errors.New("CANARY encoder secret CID")
	})
	require.Nil(t, encoded)
	requireRecordJSONViolation(t, err, "encoding")
	assert.NotContains(t, err.Error(), "CANARY")

	encoded, err = recordToJSONWithEncoder(valid, func(any) ([]byte, error) {
		return []byte(`{"$type":"CANARY malformed CID"`), nil
	})
	require.Nil(t, encoded)
	requireRecordJSONViolation(t, err, "reconstruction")
	assert.NotContains(t, err.Error(), "CANARY")

	encoded, err = recordToJSONWithEncoder(valid, func(any) ([]byte, error) {
		return bytes.Repeat([]byte(" "), maxFileSetRecordJSONBytes+1), nil
	})
	require.Nil(t, encoded)
	requireRecordJSONViolation(t, err, "size_limit")
}

func TestRecordToJSONIsDeterministicAndDoesNotShareBuffers(t *testing.T) {
	input, err := EncodeSnapshot(fixtureSnapshotValue(t))
	require.NoError(t, err)
	originalInput := bytes.Clone(input)
	first, err := RecordToJSON(input)
	require.NoError(t, err)
	second, err := RecordToJSON(input)
	require.NoError(t, err)
	assert.Equal(t, first, second)
	first[0] ^= 0xff
	assert.Equal(t, originalInput, input)
	assert.NotEqual(t, first, second)
	assertRecordJSONSDKRoundTrip(t, input, second, "")
}

func assertRecordJSONSDKRoundTrip(t *testing.T, original, encoded []byte, expectedCID string) {
	t.Helper()
	parsed, err := atdata.UnmarshalJSON(encoded)
	require.NoError(t, err)
	reconstructed, err := atdata.MarshalCBOR(parsed)
	require.NoError(t, err)
	assert.Equal(t, original, reconstructed)
	originalCID, err := RecordCID(original)
	require.NoError(t, err)
	reconstructedCID, err := RecordCID(reconstructed)
	require.NoError(t, err)
	assert.Equal(t, originalCID, reconstructedCID)
	if expectedCID != "" {
		identifier, err := cid.Cast(originalCID)
		require.NoError(t, err)
		assert.Equal(t, expectedCID, identifier.String())
	}
}

func requireRecordJSONViolation(t *testing.T, err error, reason string) {
	t.Helper()
	require.ErrorIs(t, err, ErrRecordJSON)
	var problem *ViolationError
	require.ErrorAs(t, err, &problem)
	assert.Equal(t, "record", problem.Field())
	assert.Equal(t, reason, problem.Reason())
}

func TestRecordToJSONFileSetCarriesTheTargetLayout(t *testing.T) {
	record := fixtureFileSetRecord(t)
	encoded, err := EncodeSnapshot(record)
	require.NoError(t, err)
	jsonBytes, err := RecordToJSON(encoded)
	require.NoError(t, err)
	assert.Contains(
		t,
		string(jsonBytes),
		`"form":"entries","target":{"id":"files","root":{"base":"xdg-config","kind":"directory","path":"dotfiles"},"source":"files","source_version":1}`,
	)
	assertRecordJSONSDKRoundTrip(t, encoded, jsonBytes, "")
}

func FuzzRecordToJSON(f *testing.F) {
	_, snapshotCBOR := fixtureSnapshot(f, []byte("record JSON fuzz seed"), 0, nil, 1)
	f.Add(snapshotCBOR)
	parentCID, err := RecordCID(snapshotCBOR)
	require.NoError(f, err)
	successor, successorCBOR := fixtureSnapshot(f, []byte("record JSON successor seed"), 1, parentCID, 2)
	f.Add(successorCBOR)
	successorCID, err := RecordCID(successorCBOR)
	require.NoError(f, err)
	headCBOR, err := EncodeHead(HeadRecord{
		SchemaVersion:  SchemaVersion,
		Vault:          successor.Vault,
		PublicationSeq: successor.PublicationSeq,
		SnapshotCID:    successorCID,
	})
	require.NoError(f, err)
	f.Add(headCBOR)

	f.Fuzz(func(t *testing.T, data []byte) {
		expectedCID, validationErr := RecordCID(data)
		encoded, err := RecordToJSON(data)
		if validationErr != nil {
			require.Nil(t, encoded)
			cause := errors.Unwrap(validationErr)
			require.Error(t, cause)
			require.ErrorIs(t, err, cause)
			var expected *ViolationError
			var actual *ViolationError
			require.ErrorAs(t, validationErr, &expected)
			require.ErrorAs(t, err, &actual)
			require.Equal(t, expected.Field(), actual.Field())
			require.Equal(t, expected.Reason(), actual.Reason())
			require.NotErrorIs(t, err, ErrRecordJSON)
			return
		}

		require.NoError(t, err)
		require.NotNil(t, encoded)
		require.LessOrEqual(t, len(encoded), recordJSONLimit(data))
		parsed, err := atdata.UnmarshalJSON(encoded)
		require.NoError(t, err)
		reconstructed, err := atdata.MarshalCBOR(parsed)
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, reconstructed))
		actualCID, err := RecordCID(reconstructed)
		require.NoError(t, err)
		require.True(t, bytes.Equal(expectedCID, actualCID))
	})
}
