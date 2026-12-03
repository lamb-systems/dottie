package publication

import (
	"encoding/hex"
	"strings"
)

const HeadRKeySelf = "self"

type KeyLayout string

const (
	KeyLayoutOriginal KeyLayout = ""
	KeyLayoutExtra    KeyLayout = "extra"
)

func (layout KeyLayout) Valid() bool {
	return layout == KeyLayoutOriginal || layout == KeyLayoutExtra
}

func (layout KeyLayout) HeadRKey(vault [32]byte) (string, error) {
	if err := checkLayoutVault(layout, vault); err != nil {
		return "", err
	}
	if layout == KeyLayoutOriginal {
		return HeadRKeySelf, nil
	}
	return hex.EncodeToString(vault[:]), nil
}

func ParseHeadRKey(expected [32]byte, rkey string) (KeyLayout, error) {
	if err := checkLayoutVault(KeyLayoutOriginal, expected); err != nil {
		return "", err
	}
	if rkey == HeadRKeySelf {
		return KeyLayoutOriginal, nil
	}
	if rkey != hex.EncodeToString(expected[:]) {
		return "", violation(ErrBinding, "headKey", "mismatch")
	}
	return KeyLayoutExtra, nil
}

func SplitHeadRKey(rkey string) (KeyLayout, [32]byte, error) {
	if rkey == HeadRKeySelf {
		return KeyLayoutOriginal, [32]byte{}, nil
	}
	vault, ok := decodeVaultFingerprint(rkey)
	if !ok {
		return "", [32]byte{}, violation(ErrBinding, "headKey", "mismatch")
	}
	if allZero(vault[:]) {
		return "", [32]byte{}, violation(ErrBinding, "vault", "zero")
	}
	return KeyLayoutExtra, vault, nil
}

func (layout KeyLayout) SnapshotRKey(vault [32]byte, canonicalKey string) (string, error) {
	if err := checkLayoutVault(layout, vault); err != nil {
		return "", err
	}
	if _, err := ParseSequenceKey(canonicalKey); err != nil {
		return "", err
	}
	if layout == KeyLayoutOriginal {
		return canonicalKey, nil
	}
	return hex.EncodeToString(vault[:]) + "-" + canonicalKey, nil
}

func (layout KeyLayout) CanonicalSnapshotKey(vault [32]byte, rkey string) (string, error) {
	if err := checkLayoutVault(layout, vault); err != nil {
		return "", err
	}
	if layout == KeyLayoutOriginal {
		if _, err := ParseSequenceKey(rkey); err != nil {
			return "", err
		}
		return rkey, nil
	}
	envelopeBytes := hex.EncodedLen(32) + 1 + SequenceKeyLength
	if len(rkey) != envelopeBytes || rkey[hex.EncodedLen(32)] != '-' ||
		rkey[:hex.EncodedLen(32)] != hex.EncodeToString(vault[:]) {
		return "", violation(ErrBinding, "snapshotKey", "mismatch")
	}
	canonical := rkey[hex.EncodedLen(32)+1:]
	if _, err := ParseSequenceKey(canonical); err != nil {
		return "", err
	}
	return canonical, nil
}

func SplitSnapshotRKey(rkey string) (KeyLayout, [32]byte, string, error) {
	if len(rkey) == SequenceKeyLength {
		if _, err := ParseSequenceKey(rkey); err != nil {
			return "", [32]byte{}, "", err
		}
		return KeyLayoutOriginal, [32]byte{}, rkey, nil
	}
	envelopeBytes := hex.EncodedLen(32) + 1 + SequenceKeyLength
	if len(rkey) != envelopeBytes || rkey[hex.EncodedLen(32)] != '-' {
		return "", [32]byte{}, "", violation(ErrBinding, "snapshotKey", "mismatch")
	}
	vault, ok := decodeVaultFingerprint(rkey[:hex.EncodedLen(32)])
	if !ok {
		return "", [32]byte{}, "", violation(ErrBinding, "snapshotKey", "mismatch")
	}
	if allZero(vault[:]) {
		return "", [32]byte{}, "", violation(ErrBinding, "vault", "zero")
	}
	canonical := rkey[hex.EncodedLen(32)+1:]
	if _, err := ParseSequenceKey(canonical); err != nil {
		return "", [32]byte{}, "", err
	}
	return KeyLayoutExtra, vault, canonical, nil
}

func checkLayoutVault(layout KeyLayout, vault [32]byte) error {
	if !layout.Valid() {
		return violation(ErrBinding, "layout", "unsupported")
	}
	if allZero(vault[:]) {
		return violation(ErrBinding, "vault", "zero")
	}
	return nil
}

func decodeVaultFingerprint(value string) ([32]byte, bool) {
	if len(value) != hex.EncodedLen(32) || strings.ToLower(value) != value {
		return [32]byte{}, false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return [32]byte{}, false
	}
	var vault [32]byte
	copy(vault[:], decoded)
	return vault, true
}
