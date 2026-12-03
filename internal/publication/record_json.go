package publication

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/bluesky-social/indigo/atproto/atdata"
)

const (
	maxRecordJSONBytes        = 8192
	maxFileSetRecordJSONBytes = 2 * MaxFileSetRecordBytes
)

var ErrRecordJSON = errors.New("publication record JSON conversion failed")

func RecordToJSON(canonicalRecord []byte) ([]byte, error) {
	return recordToJSONWithEncoder(canonicalRecord, json.Marshal)
}

func recordToJSONWithEncoder(canonicalRecord []byte, encode func(any) ([]byte, error)) ([]byte, error) {
	expectedCID, err := RecordCID(canonicalRecord)
	if err != nil {
		return nil, err
	}

	value, err := recordJSONValue(canonicalRecord)
	if err != nil {
		if errors.Is(err, ErrPackedPayloadRequired) {
			return nil, err
		}
		return nil, recordJSONViolation("encoding")
	}
	if encode == nil {
		return nil, recordJSONViolation("encoding")
	}
	encoded, err := encode(value)
	if err != nil {
		return nil, recordJSONViolation("encoding")
	}
	if len(encoded) > recordJSONLimit(canonicalRecord) {
		return nil, recordJSONViolation("size_limit")
	}

	parsed, err := atdata.UnmarshalJSON(encoded)
	if err != nil {
		return nil, recordJSONViolation("reconstruction")
	}
	reconstructed, err := atdata.MarshalCBOR(parsed)
	if err != nil {
		return nil, recordJSONViolation("reconstruction")
	}
	reconstructedCID, err := RecordCID(reconstructed)
	if err != nil {
		return nil, recordJSONViolation("reconstruction")
	}
	if !bytes.Equal(expectedCID, reconstructedCID) {
		return nil, recordJSONViolation("cid_mismatch")
	}
	if !bytes.Equal(canonicalRecord, reconstructed) {
		return nil, recordJSONViolation("byte_mismatch")
	}
	return bytes.Clone(encoded), nil
}

func recordJSONValue(canonicalRecord []byte) (map[string]any, error) {
	object, err := decodeSnapshotObject(canonicalRecord)
	if err != nil {
		return nil, err
	}
	typeID, ok := object["$type"].(string)
	if !ok {
		return nil, ErrInvalidRecord
	}
	switch typeID {
	case SnapshotNSID:
		record, err := DecodeSnapshot(canonicalRecord)
		if err != nil {
			return nil, err
		}
		value := map[string]any{
			"$type":          SnapshotNSID,
			"schemaVersion":  record.SchemaVersion,
			"vault":          atdata.Bytes(cloneRecordBytes(record.Vault[:])),
			"publicationId":  atdata.Bytes(cloneRecordBytes(record.PublicationID[:])),
			"publicationSeq": int64(record.PublicationSeq),
			"parent":         atdata.Bytes(cloneRecordBytes(record.Parent)),
		}
		segments, err := encodeSegments(record.Segments)
		if err != nil {
			return nil, err
		}
		value["segments"] = segments
		return value, nil
	case HeadNSID:
		record, err := DecodeHead(canonicalRecord)
		if err != nil {
			return nil, err
		}
		value := map[string]any{
			"$type":          HeadNSID,
			"schemaVersion":  record.SchemaVersion,
			"vault":          atdata.Bytes(cloneRecordBytes(record.Vault[:])),
			"publicationSeq": int64(record.PublicationSeq),
			"snapshotCid":    atdata.Bytes(cloneRecordBytes(record.SnapshotCID)),
		}
		return value, nil
	case RegistryNSID:
		record, err := DecodeRegistry(canonicalRecord)
		if err != nil {
			return nil, err
		}
		vaults := make([]any, 0, len(record.Vaults))
		for _, entry := range record.Vaults {
			item := map[string]any{
				"vault": atdata.Bytes(cloneRecordBytes(entry.Vault[:])),
				"head":  entry.Head,
			}
			if entry.Alias != "" {
				item["alias"] = entry.Alias
			}
			vaults = append(vaults, item)
		}
		value := map[string]any{
			"$type":         RegistryNSID,
			"schemaVersion": record.SchemaVersion,
			"vaults":        vaults,
		}
		if record.Default != ([32]byte{}) {
			value["default"] = atdata.Bytes(cloneRecordBytes(record.Default[:]))
		}
		return value, nil
	default:
		return nil, ErrInvalidRecord
	}
}

func recordJSONLimit(record []byte) int {
	object, err := decodeSnapshotObject(record)
	if err != nil {
		return maxRecordJSONBytes
	}
	if _, fileSet := object["entries"]; fileSet {
		return maxFileSetRecordJSONBytes
	}
	if _, segments := object["segments"]; segments {
		return maxFileSetRecordJSONBytes
	}
	return maxRecordJSONBytes
}

func cloneRecordBytes(value []byte) []byte {
	cloned := make([]byte, len(value))
	copy(cloned, value)
	return cloned
}

func recordJSONViolation(reason string) error {
	return violation(ErrRecordJSON, "record", reason)
}
