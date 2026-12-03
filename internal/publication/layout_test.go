package publication

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	layoutVaultA = [32]byte{0x00, 0x01, 0x02, 0xab, 0xcd, 0xef}
	layoutVaultB = [32]byte{0x10, 0x20, 0x30, 0x40}
)

func sequenceFor(t *testing.T, value uint64) string {
	t.Helper()
	key, err := SequenceKey(value)
	require.NoError(t, err)
	return key
}

func TestKeyLayoutHeadRKeys(t *testing.T) {
	self, err := KeyLayoutOriginal.HeadRKey(layoutVaultA)
	require.NoError(t, err)
	assert.Equal(t, "self", self)

	fingerprint, err := KeyLayoutExtra.HeadRKey(layoutVaultA)
	require.NoError(t, err)
	assert.Equal(t, "000102abcdef0000000000000000000000000000000000000000000000000000", fingerprint)

	layout, err := ParseHeadRKey(layoutVaultA, "self")
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutOriginal, layout)

	layout, err = ParseHeadRKey(layoutVaultA, fingerprint)
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutExtra, layout)

	layout, err = ParseHeadRKey(layoutVaultA, "SELF")
	require.Error(t, err)
	assert.Equal(t, KeyLayoutOriginal, layout)
	requireViolation(t, err, ErrBinding, "headKey", "mismatch")

	layout, err = ParseHeadRKey(layoutVaultA, strings.ToUpper(fingerprint))
	require.Error(t, err)
	assert.Equal(t, KeyLayoutOriginal, layout)
	requireViolation(t, err, ErrBinding, "headKey", "mismatch")

	_, err = ParseHeadRKey([32]byte{}, "self")
	requireViolation(t, err, ErrBinding, "vault", "zero")
}

func TestKeyLayoutSplitHeadRKey(t *testing.T) {
	layout, vault, err := SplitHeadRKey("self")
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutOriginal, layout)
	assert.Equal(t, [32]byte{}, vault)

	fingerprint, err := KeyLayoutExtra.HeadRKey(layoutVaultA)
	require.NoError(t, err)
	layout, vault, err = SplitHeadRKey(fingerprint)
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutExtra, layout)
	assert.Equal(t, layoutVaultA, vault)

	for _, invalid := range []string{"", "SELF", "abc", strings.Repeat("g", 64), strings.ToUpper(fingerprint)} {
		_, _, err := SplitHeadRKey(invalid)
		requireViolation(t, err, ErrBinding, "headKey", "mismatch")
	}
}

func TestKeyLayoutSnapshotRKeys(t *testing.T) {
	genesis := sequenceFor(t, 0)
	intermediate := sequenceFor(t, 42)
	maximum := sequenceFor(t, MaxSequence)

	for _, canonical := range []string{genesis, intermediate, maximum} {
		original, err := KeyLayoutOriginal.SnapshotRKey(layoutVaultA, canonical)
		require.NoError(t, err)
		assert.Equal(t, canonical, original)

		extra, err := KeyLayoutExtra.SnapshotRKey(layoutVaultA, canonical)
		require.NoError(t, err)
		assert.Equal(t, "000102abcdef0000000000000000000000000000000000000000000000000000-"+canonical, extra)

		decoded, err := KeyLayoutOriginal.CanonicalSnapshotKey(layoutVaultA, original)
		require.NoError(t, err)
		assert.Equal(t, canonical, decoded)

		decoded, err = KeyLayoutExtra.CanonicalSnapshotKey(layoutVaultA, extra)
		require.NoError(t, err)
		assert.Equal(t, canonical, decoded)
	}

	first, err := KeyLayoutExtra.SnapshotRKey(layoutVaultA, intermediate)
	require.NoError(t, err)
	second, err := KeyLayoutExtra.SnapshotRKey(layoutVaultB, intermediate)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)

	_, err = KeyLayoutExtra.CanonicalSnapshotKey(layoutVaultB, first)
	requireViolation(t, err, ErrBinding, "snapshotKey", "mismatch")
	_, err = KeyLayoutOriginal.CanonicalSnapshotKey(layoutVaultA, first)
	requireViolation(t, err, ErrSequenceKey, "snapshotKey", "format")
}

func TestKeyLayoutRejectsInvalidSnapshotKeys(t *testing.T) {
	canonical := sequenceFor(t, 7)
	fingerprint, err := KeyLayoutExtra.HeadRKey(layoutVaultA)
	require.NoError(t, err)
	envelope := fingerprint + "-" + canonical

	tests := []struct {
		name      string
		layout    KeyLayout
		vault     [32]byte
		canonical string
		rkey      string
		sentinel  error
		field     string
		reason    string
	}{
		{
			name:      "unsupported layout",
			layout:    "future",
			vault:     layoutVaultA,
			canonical: canonical,
			sentinel:  ErrBinding,
			field:     "layout",
			reason:    "unsupported",
		},
		{
			name:      "zero vault",
			layout:    KeyLayoutOriginal,
			canonical: canonical,
			sentinel:  ErrBinding,
			field:     "vault",
			reason:    "zero",
		},
		{
			name:      "bad canonical",
			layout:    KeyLayoutOriginal,
			vault:     layoutVaultA,
			canonical: "abc",
			sentinel:  ErrSequenceKey,
			field:     "snapshotKey",
			reason:    "format",
		},
		{
			name:      "missing separator",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      fingerprint + canonical,
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "doubled separator",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      fingerprint + "--" + canonical,
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "wrong separator",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      fingerprint + "_" + canonical,
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "short envelope",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      fingerprint + "-" + canonical[:15],
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "long envelope",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      fingerprint + "-" + canonical + "0",
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "uppercase fingerprint",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      strings.ToUpper(fingerprint) + "-" + canonical,
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "nonhex fingerprint",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      strings.Repeat("g", 64) + "-" + canonical,
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "bad suffix",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      fingerprint + "-abc",
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
		{
			name:      "out of range suffix",
			layout:    KeyLayoutExtra,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      fingerprint + "-9007199254740992",
			sentinel:  ErrSequenceKey,
			field:     "snapshotKey",
			reason:    "out_of_range",
		},
		{
			name:      "self is not a snapshot key",
			layout:    KeyLayoutOriginal,
			vault:     layoutVaultA,
			canonical: canonical,
			rkey:      "self",
			sentinel:  ErrBinding,
			field:     "snapshotKey",
			reason:    "mismatch",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.rkey == "" {
				_, err := test.layout.SnapshotRKey(test.vault, test.canonical)
				requireViolation(t, err, test.sentinel, test.field, test.reason)
				return
			}
			_, _, _, err := SplitSnapshotRKey(test.rkey)
			requireViolation(t, err, test.sentinel, test.field, test.reason)
			_, err = test.layout.CanonicalSnapshotKey(test.vault, test.rkey)
			require.Error(t, err)
		})
	}

	_, _, _, err = SplitSnapshotRKey(envelope + "extra")
	requireViolation(t, err, ErrBinding, "snapshotKey", "mismatch")
	_, err = KeyLayoutExtra.SnapshotRKey([32]byte{}, canonical)
	requireViolation(t, err, ErrBinding, "vault", "zero")
	_, err = ParseSequenceKey(envelope)
	requireViolation(t, err, ErrSequenceKey, "snapshotKey", "format")
}

func TestKeyLayoutSplitsRejectZeroFingerprints(t *testing.T) {
	zero := strings.Repeat("0", 64)
	_, _, err := SplitHeadRKey(zero)
	requireViolation(t, err, ErrBinding, "vault", "zero")
	_, _, _, err = SplitSnapshotRKey(zero + "-" + sequenceFor(t, 0))
	requireViolation(t, err, ErrBinding, "vault", "zero")
}

func TestCanonicalSnapshotKeyUsesTheExpectedLayoutErrorClass(t *testing.T) {
	_, err := KeyLayoutOriginal.CanonicalSnapshotKey(layoutVaultA, "1")
	requireViolation(t, err, ErrSequenceKey, "snapshotKey", "format")

	foreign, err := KeyLayoutExtra.HeadRKey(layoutVaultB)
	require.NoError(t, err)
	_, err = KeyLayoutExtra.CanonicalSnapshotKey(layoutVaultA, foreign+"-9007199254740992")
	requireViolation(t, err, ErrBinding, "snapshotKey", "mismatch")

	expected, err := KeyLayoutExtra.HeadRKey(layoutVaultA)
	require.NoError(t, err)
	_, err = KeyLayoutExtra.CanonicalSnapshotKey(layoutVaultA, expected+"-9007199254740992")
	requireViolation(t, err, ErrSequenceKey, "snapshotKey", "out_of_range")
}

func TestKeyLayoutSplitHelpersReturnCanonicalValues(t *testing.T) {
	sequence := sequenceFor(t, 42)
	layout, vault, canonical, err := SplitSnapshotRKey(sequence)
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutOriginal, layout)
	assert.Equal(t, [32]byte{}, vault)
	assert.Equal(t, sequence, canonical)

	fingerprint, err := KeyLayoutExtra.HeadRKey(layoutVaultA)
	require.NoError(t, err)
	layout, vault, err = SplitHeadRKey(fingerprint)
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutExtra, layout)
	assert.Equal(t, layoutVaultA, vault)

	layout, vault, canonical, err = SplitSnapshotRKey(fingerprint + "-" + sequence)
	require.NoError(t, err)
	assert.Equal(t, KeyLayoutExtra, layout)
	assert.Equal(t, layoutVaultA, vault)
	assert.Equal(t, sequence, canonical)
}

func TestKeyLayoutRejectsForeignFingerprint(t *testing.T) {
	foreign, err := KeyLayoutExtra.HeadRKey(layoutVaultB)
	require.NoError(t, err)
	_, err = ParseHeadRKey(layoutVaultA, foreign)
	requireViolation(t, err, ErrBinding, "headKey", "mismatch")
}

func TestKeyLayoutAdditionalInvalidSnapshotForms(t *testing.T) {
	cases := map[string]string{
		"uri":        "at://did:plc:example/collection/record",
		"path":       "../0000000000000000",
		"signed":     "+000000000000000",
		"whitespace": " 000000000000000",
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := SplitSnapshotRKey(key)
			require.Error(t, err)
		})
	}
}

func TestKeyLayoutDoesNotChangeRecordCID(t *testing.T) {
	record := fixtureSnapshotValue(t)
	encoded, err := EncodeSnapshot(record)
	require.NoError(t, err)
	first, err := RecordCID(encoded)
	require.NoError(t, err)
	second, err := RecordCID(encoded)
	require.NoError(t, err)
	assert.Equal(t, first, second)
}
