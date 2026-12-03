package publication

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryEncodeDecodeRoundTripPreservesAliases(t *testing.T) {
	record := RegistryRecord{
		SchemaVersion: SchemaVersion,
		Vaults: []RegistryEntry{
			{Vault: fixtureVault(), Head: fixtureRegistryHead("self"), Alias: "main"},
			{Vault: fixtureRegistryVault(7), Head: fixtureRegistryHead("0000000000000000")},
		},
	}
	encoded, err := EncodeRegistry(record)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(encoded), MaxRecordBytes)

	decoded, err := DecodeRegistry(encoded)
	require.NoError(t, err)
	assert.Equal(t, record, decoded)
	assert.Empty(t, decoded.Vaults[1].Alias)
}

func TestRegistryEncodingHoldsTheDeclaredVaultCountAtTheRecordLimit(t *testing.T) {
	encoded, err := EncodeRegistry(RegistryRecord{
		SchemaVersion: SchemaVersion,
		Vaults:        fixtureRegistryVaults(MaxRegistryVaults),
	})
	require.NoError(t, err)
	assert.LessOrEqual(t, len(encoded), MaxRecordBytes)

	decoded, err := DecodeRegistry(encoded)
	require.NoError(t, err)
	assert.Len(t, decoded.Vaults, MaxRegistryVaults)
}

func TestRegistryEncodeRefusesRecordsOutsideTheContract(t *testing.T) {
	valid := RegistryRecord{
		SchemaVersion: SchemaVersion,
		Vaults:        []RegistryEntry{{Vault: fixtureVault(), Head: fixtureRegistryHead("self")}},
	}
	cases := []struct {
		name   string
		record RegistryRecord
		field  string
		reason string
	}{
		{
			name:   "no vaults",
			record: RegistryRecord{SchemaVersion: SchemaVersion},
			field:  "vaults",
			reason: "length",
		},
		{
			name: "unsupported version",
			record: RegistryRecord{
				SchemaVersion: 1,
				Vaults:        valid.Vaults,
			},
			field:  "schemaVersion",
			reason: "unsupported",
		},
		{
			name: "zero vault",
			record: RegistryRecord{
				SchemaVersion: SchemaVersion,
				Vaults:        []RegistryEntry{{Head: fixtureRegistryHead("self")}},
			},
			field:  "vault",
			reason: "zero",
		},
		{
			name: "duplicate vault",
			record: RegistryRecord{
				SchemaVersion: SchemaVersion,
				Vaults: []RegistryEntry{
					{Vault: fixtureVault(), Head: fixtureRegistryHead("self")},
					{Vault: fixtureVault(), Head: fixtureRegistryHead("0000000000000000")},
				},
			},
			field:  "vault",
			reason: "duplicate",
		},
		{
			name: "duplicate alias",
			record: RegistryRecord{
				SchemaVersion: SchemaVersion,
				Vaults: []RegistryEntry{
					{Vault: fixtureVault(), Head: fixtureRegistryHead("self"), Alias: "main"},
					{Vault: fixtureRegistryVault(7), Head: fixtureRegistryHead("0000000000000000"), Alias: "main"},
				},
			},
			field:  "alias",
			reason: "duplicate",
		},
		{
			name: "uppercase alias",
			record: RegistryRecord{
				SchemaVersion: SchemaVersion,
				Vaults: []RegistryEntry{
					{Vault: fixtureVault(), Head: fixtureRegistryHead("self"), Alias: "Main"},
				},
			},
			field:  "alias",
			reason: "format",
		},
		{
			name: "alias over the limit",
			record: RegistryRecord{
				SchemaVersion: SchemaVersion,
				Vaults: []RegistryEntry{{
					Vault: fixtureVault(),
					Head:  fixtureRegistryHead("self"),
					Alias: strings.Repeat("a", MaxAliasBytes+1),
				}},
			},
			field:  "alias",
			reason: "length",
		},
		{
			name: "more vaults than the record can hold",
			record: RegistryRecord{
				SchemaVersion: SchemaVersion,
				Vaults:        fixtureRegistryVaults(MaxRegistryVaults + 1),
			},
			field:  "vaults",
			reason: "length",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := EncodeRegistry(testCase.record)
			requireViolation(t, err, ErrInvalidRecord, testCase.field, testCase.reason)
		})
	}
}

func TestRegistryEncodeRefusesARecordOverTheSizeLimit(t *testing.T) {
	vaults := make([]RegistryEntry, 0, MaxRegistryVaults)
	for index := range MaxRegistryVaults {
		vaults = append(vaults, RegistryEntry{
			Vault: fixtureRegistryVault(byte(index + 1)),
			Head:  HeadNSID + "/" + fixtureRegistryRKey(index) + strings.Repeat("a", 400),
		})
	}
	_, err := EncodeRegistry(RegistryRecord{SchemaVersion: SchemaVersion, Vaults: vaults})
	requireViolation(t, err, ErrInvalidRecord, "record", "size_limit")
}

func TestIndependentMalformedRegistryCBORIsRejectedWithoutPartialRecords(t *testing.T) {
	base := fixtureRegistryValue(t)
	cases := []struct {
		name    string
		encoded []byte
		want    error
		field   string
		reason  string
	}{
		{
			name: "v1 type",
			encoded: independentRecordMutation(
				t,
				base,
				func(value map[string]any) { value["$type"] = "systems.lamb.dottie.vaultRegistry" },
			),
			want:   ErrInvalidRecord,
			field:  "$type",
			reason: "unsupported",
		},
		{
			name: "unsupported version",
			encoded: independentRecordMutation(
				t,
				base,
				func(value map[string]any) { value["schemaVersion"] = int64(1) },
			),
			want:   ErrInvalidRecord,
			field:  "schemaVersion",
			reason: "unsupported",
		},
		{
			name: "unexpected field",
			encoded: independentRecordMutation(
				t,
				base,
				func(value map[string]any) { value["unexpected"] = true },
			),
			want:   ErrInvalidRecord,
			field:  "record",
			reason: "fields",
		},
		{
			name: "missing vaults",
			encoded: independentRecordMutation(t, base, func(value map[string]any) {
				delete(value, "vaults")
				value["entries"] = []any{}
			}),
			want:   ErrInvalidRecord,
			field:  "vaults",
			reason: "missing",
		},
		{
			name:    "vaults is not a list",
			encoded: independentRecordMutation(t, base, func(value map[string]any) { value["vaults"] = "main" }),
			want:    ErrInvalidRecord,
			field:   "vaults",
			reason:  "type",
		},
		{
			name:    "no vaults",
			encoded: independentRecordMutation(t, base, func(value map[string]any) { value["vaults"] = []any{} }),
			want:    ErrInvalidRecord,
			field:   "vaults",
			reason:  "length",
		},
		{
			name: "too many vaults",
			encoded: independentRecordMutation(t, base, func(value map[string]any) {
				items := value["vaults"].([]any)
				first := items[0]
				for range MaxRegistryVaults {
					items = append(items, first)
				}
				value["vaults"] = items
			}),
			want:   ErrInvalidRecord,
			field:  "vaults",
			reason: "length",
		},
		{
			name: "entry is not an object",
			encoded: independentRecordMutation(
				t,
				base,
				func(value map[string]any) { value["vaults"] = []any{"main"} },
			),
			want:   ErrInvalidRecord,
			field:  "vaults",
			reason: "type",
		},
		{
			name: "unexpected entry field",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["storage"] = "public"
			})),
			want:   ErrInvalidRecord,
			field:  "vaults",
			reason: "fields",
		},
		{
			name: "vault is not bytes",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["vault"] = "not-bytes"
			})),
			want:   ErrInvalidRecord,
			field:  "vault",
			reason: "length",
		},
		{
			name: "short vault",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["vault"] = bytes.Repeat([]byte{1}, 31)
			})),
			want:   ErrInvalidRecord,
			field:  "vault",
			reason: "length",
		},
		{
			name: "zero vault",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["vault"] = make([]byte, 32)
			})),
			want:   ErrInvalidRecord,
			field:  "vault",
			reason: "zero",
		},
		{
			name: "duplicate vault",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 1, func(entry map[string]any) {
				duplicate := fixtureVault()
				entry["vault"] = bytes.Clone(duplicate[:])
			})),
			want:   ErrInvalidRecord,
			field:  "vault",
			reason: "duplicate",
		},
		{
			name: "head is not a string",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["head"] = int64(1)
			})),
			want:   ErrInvalidRecord,
			field:  "head",
			reason: "type",
		},
		{
			name: "head with an absolute at-uri",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["head"] = "at://did:plc:abcdefghijklmnopqrstuvwx/" + HeadNSID + "/self"
			})),
			want:   ErrInvalidRecord,
			field:  "head",
			reason: "form",
		},
		{
			name: "head naming another repository",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["head"] = "other.example/" + HeadNSID + "/self"
			})),
			want:   ErrInvalidRecord,
			field:  "head",
			reason: "form",
		},
		{
			name: "head with a two-part collection",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["head"] = "vaultHeadV2/self"
			})),
			want:   ErrInvalidRecord,
			field:  "head",
			reason: "collection",
		},
		{
			name: "head with a leading digit in a collection segment",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["head"] = "systems.1lamb.dottie.vaultHeadV2/self"
			})),
			want:   ErrInvalidRecord,
			field:  "head",
			reason: "collection",
		},
		{
			name: "head with an invalid record key",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["head"] = fixtureRegistryHead("self!self")
			})),
			want:   ErrInvalidRecord,
			field:  "head",
			reason: "rkey",
		},
		{
			name: "duplicate head",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 1, func(entry map[string]any) {
				entry["head"] = fixtureRegistryHead("self")
			})),
			want:   ErrInvalidRecord,
			field:  "head",
			reason: "duplicate",
		},
		{
			name: "alias is not a string",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["alias"] = int64(5)
			})),
			want:   ErrInvalidRecord,
			field:  "alias",
			reason: "type",
		},
		{
			name: "alias with an uppercase letter",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["alias"] = "Main"
			})),
			want:   ErrInvalidRecord,
			field:  "alias",
			reason: "format",
		},
		{
			name: "alias starting with a separator",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["alias"] = "-main"
			})),
			want:   ErrInvalidRecord,
			field:  "alias",
			reason: "format",
		},
		{
			name: "alias over the limit",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 0, func(entry map[string]any) {
				entry["alias"] = strings.Repeat("a", MaxAliasBytes+1)
			})),
			want:   ErrInvalidRecord,
			field:  "alias",
			reason: "length",
		},
		{
			name: "explicit empty alias",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 1, func(entry map[string]any) {
				entry["alias"] = ""
			})),
			want:   ErrNonCanonical,
			field:  "record",
			reason: "byte_mismatch",
		},
		{
			name: "duplicate alias",
			encoded: independentRecordMutation(t, base, mutateRegistryEntry(t, 1, func(entry map[string]any) {
				entry["alias"] = "main"
			})),
			want:   ErrInvalidRecord,
			field:  "alias",
			reason: "duplicate",
		},
		{
			name:    "trailing item",
			encoded: append(testCBOR(base), 0x00),
			want:    ErrNonCanonical,
			field:   "record",
			reason:  "byte_mismatch",
		},
		{
			name:    "oversized record",
			encoded: bytes.Repeat([]byte{0}, MaxRecordBytes+1),
			want:    ErrInvalidRecord,
			field:   "record",
			reason:  "size_limit",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			decoded, err := DecodeRegistry(testCase.encoded)
			require.Equal(t, RegistryRecord{}, decoded)
			requireViolation(t, err, testCase.want, testCase.field, testCase.reason)
		})
	}
}

func TestValidateAliasAcceptsOnlyLowercaseLabels(t *testing.T) {
	cases := []struct {
		name   string
		alias  string
		field  string
		reason string
	}{
		{name: "short", alias: "a"},
		{name: "letters and digits", alias: "work2026"},
		{name: "separators", alias: "work-2026_laptop"},
		{name: "maximum length", alias: strings.Repeat("a", MaxAliasBytes)},
		{name: "empty", alias: "", field: "alias", reason: "length"},
		{name: "too long", alias: strings.Repeat("a", MaxAliasBytes+1), field: "alias", reason: "length"},
		{name: "uppercase", alias: "Work", field: "alias", reason: "format"},
		{name: "leading dash", alias: "-work", field: "alias", reason: "format"},
		{name: "leading underscore", alias: "_work", field: "alias", reason: "format"},
		{name: "space", alias: "my work", field: "alias", reason: "format"},
		{name: "dot", alias: "my.work", field: "alias", reason: "format"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := ValidateAlias(testCase.alias)
			if testCase.field == "" {
				require.NoError(t, err)
				return
			}
			requireViolation(t, err, ErrInvalidRecord, testCase.field, testCase.reason)
		})
	}
}

func TestRegistryRecordCIDAndJSONRoundTrip(t *testing.T) {
	record := RegistryRecord{
		SchemaVersion: SchemaVersion,
		Vaults: []RegistryEntry{
			{Vault: fixtureVault(), Head: fixtureRegistryHead("self"), Alias: "main"},
			{Vault: fixtureRegistryVault(7), Head: fixtureRegistryHead("0000000000000000")},
		},
	}
	encoded, err := EncodeRegistry(record)
	require.NoError(t, err)

	recordCID, err := RecordCID(encoded)
	require.NoError(t, err)
	assert.Equal(t, independentCID(t, encoded, cid.DagCBOR), recordCID)

	converted, err := RecordToJSON(encoded)
	require.NoError(t, err)
	var document struct {
		Type    string `json:"$type"`
		Vaults  []any  `json:"vaults"`
		Version int64  `json:"schemaVersion"`
	}
	require.NoError(t, json.Unmarshal(converted, &document))
	assert.Equal(t, RegistryNSID, document.Type)
	assert.Equal(t, SchemaVersion, document.Version)
	require.Len(t, document.Vaults, 2)
	entry, ok := document.Vaults[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, fixtureRegistryHead("self"), entry["head"])
	assert.Equal(t, "main", entry["alias"])
	second, ok := document.Vaults[1].(map[string]any)
	require.True(t, ok)
	assert.NotContains(t, second, "alias")
}

func fixtureRegistryValue(t testing.TB) map[string]any {
	t.Helper()
	first := fixtureVault()
	return map[string]any{
		"$type":         RegistryNSID,
		"schemaVersion": SchemaVersion,
		"vaults": []any{
			map[string]any{
				"vault": bytes.Clone(first[:]),
				"head":  fixtureRegistryHead("self"),
				"alias": "main",
			},
			map[string]any{
				"vault": bytes.Repeat([]byte{1}, 32),
				"head":  fixtureRegistryHead("0000000000000000"),
			},
		},
	}
}

func mutateRegistryEntry(t testing.TB, index int, mutate func(map[string]any)) func(map[string]any) {
	t.Helper()
	return func(value map[string]any) {
		items, ok := value["vaults"].([]any)
		require.True(t, ok)
		require.Greater(t, len(items), index)
		entry, ok := items[index].(map[string]any)
		require.True(t, ok)
		mutate(entry)
	}
}

func fixtureRegistryVaults(count int) []RegistryEntry {
	vaults := make([]RegistryEntry, 0, count)
	for index := range count {
		vaults = append(vaults, RegistryEntry{
			Vault: fixtureRegistryVault(byte(index + 1)),
			Head:  fixtureRegistryHead(fixtureRegistryRKey(index)),
			Alias: strings.Repeat("a", MaxAliasBytes-16) + fixtureRegistryRKey(index),
		})
	}
	return vaults
}

func fixtureRegistryHead(rkey string) string {
	return HeadNSID + "/" + rkey
}

func fixtureRegistryRKey(index int) string {
	key, err := SequenceKey(uint64(index))
	if err != nil {
		panic(err)
	}
	return key
}

func fixtureRegistryVault(seed byte) [32]byte {
	var value [32]byte
	for index := range value {
		value[index] = seed
	}
	return value
}

func TestRegistryEntryLayoutMatchesTheHeadVault(t *testing.T) {
	vault := fixtureVault()
	head, err := KeyLayoutExtra.HeadRKey(vault)
	require.NoError(t, err)

	layout, err := RegistryEntryLayout(RegistryEntry{Vault: vault, Head: HeadNSID + "/" + head})
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutExtra, layout)

	layout, err = RegistryEntryLayout(RegistryEntry{Vault: vault, Head: HeadNSID + "/" + HeadRKeySelf})
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutOriginal, layout)

	_, err = RegistryEntryLayout(RegistryEntry{Vault: vault, Head: HeadNSID + "/current"})
	requireViolation(t, err, ErrInvalidRecord, "head", "rkey")

	_, err = RegistryEntryLayout(RegistryEntry{Vault: vault, Head: SnapshotNSID + "/" + HeadRKeySelf})
	requireViolation(t, err, ErrInvalidRecord, "head", "collection")
}

func TestRegistryDefaultRoundTripsAndMustNameAListedVault(t *testing.T) {
	first, second := fixtureRegistryVaults(2)[0], fixtureRegistryVaults(2)[1]
	record := RegistryRecord{
		SchemaVersion: SchemaVersion, Vaults: []RegistryEntry{first, second}, Default: second.Vault,
	}
	encoded, err := EncodeRegistry(record)
	require.NoError(t, err)
	decoded, err := DecodeRegistry(encoded)
	require.NoError(t, err)
	assert.Equal(t, second.Vault, decoded.Default)

	record.Default = [32]byte{0x7f}
	_, err = EncodeRegistry(record)
	requireViolation(t, err, ErrInvalidRecord, "default", "vault")
}
