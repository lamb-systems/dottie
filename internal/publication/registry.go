package publication

import (
	"bytes"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atdata"
)

const (
	RegistryNSID      = "systems.lamb.dottie.vaultRegistryV2"
	MaxRegistryVaults = 8
	MaxAliasBytes     = 63
	MaxHeadPathBytes  = 512
	maxRKeyBytes      = 512
)

var registryKeys = []string{"$type", "schemaVersion", "vaults", "default"}

var registryEntryKeys = []string{"vault", "head"}

type RegistryEntry struct {
	Vault [32]byte
	Head  string
	Alias string
}

type RegistryRecord struct {
	SchemaVersion int64
	Vaults        []RegistryEntry
	Default       [32]byte
}

func EncodeRegistry(record RegistryRecord) ([]byte, error) {
	if err := validateRegistry(record); err != nil {
		return nil, err
	}
	vaults := make([]any, 0, len(record.Vaults))
	for _, entry := range record.Vaults {
		item := map[string]any{
			"vault": bytes.Clone(entry.Vault[:]),
			"head":  entry.Head,
		}
		if entry.Alias != "" {
			item["alias"] = entry.Alias
		}
		vaults = append(vaults, item)
	}
	object := map[string]any{
		"$type":         RegistryNSID,
		"schemaVersion": SchemaVersion,
		"vaults":        vaults,
	}
	if record.Default != ([32]byte{}) {
		object["default"] = bytes.Clone(record.Default[:])
	}
	encoded, err := atdata.MarshalCBOR(object)
	if err != nil {
		return nil, violation(ErrInvalidRecord, "record", "encode")
	}
	if len(encoded) > MaxRecordBytes {
		return nil, violation(ErrInvalidRecord, "record", "size_limit")
	}
	return encoded, nil
}

func DecodeRegistry(encoded []byte) (RegistryRecord, error) {
	object, err := decodeObject(encoded)
	if err != nil {
		return RegistryRecord{}, err
	}
	if err := checkRegistryKeys(object); err != nil {
		return RegistryRecord{}, err
	}
	if object["$type"] != RegistryNSID {
		return RegistryRecord{}, violation(ErrInvalidRecord, "$type", "unsupported")
	}
	version, ok := integer(object["schemaVersion"])
	if !ok || version != SchemaVersion {
		return RegistryRecord{}, violation(ErrInvalidRecord, "schemaVersion", "unsupported")
	}
	items, ok := object["vaults"].([]any)
	if !ok {
		return RegistryRecord{}, violation(ErrInvalidRecord, "vaults", "type")
	}
	if len(items) == 0 || len(items) > MaxRegistryVaults {
		return RegistryRecord{}, violation(ErrInvalidRecord, "vaults", "length")
	}
	var record RegistryRecord
	if rawDefault, present := object["default"]; present {
		defaultBytes, ok := byteString(rawDefault)
		if !ok || len(defaultBytes) != 32 {
			return RegistryRecord{}, violation(ErrInvalidRecord, "default", "length")
		}
		copy(record.Default[:], defaultBytes)
	}
	record.SchemaVersion = version
	record.Vaults = make([]RegistryEntry, 0, len(items))
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return RegistryRecord{}, violation(ErrInvalidRecord, "vaults", "type")
		}
		entry, err := decodeRegistryEntry(item)
		if err != nil {
			return RegistryRecord{}, err
		}
		record.Vaults = append(record.Vaults, entry)
	}
	if err := validateRegistry(record); err != nil {
		return RegistryRecord{}, err
	}
	canonical, err := EncodeRegistry(record)
	if err != nil {
		return RegistryRecord{}, err
	}
	if !bytes.Equal(encoded, canonical) {
		return RegistryRecord{}, violation(ErrNonCanonical, "record", "byte_mismatch")
	}
	return record, nil
}

func ValidateAlias(alias string) error {
	if len(alias) == 0 || len(alias) > MaxAliasBytes {
		return violation(ErrInvalidRecord, "alias", "length")
	}
	for index := range len(alias) {
		character := alias[index]
		lowercase := character >= 'a' && character <= 'z'
		digit := character >= '0' && character <= '9'
		if lowercase || digit {
			continue
		}
		if index == 0 || (character != '-' && character != '_') {
			return violation(ErrInvalidRecord, "alias", "format")
		}
	}
	return nil
}

func decodeRegistryEntry(item map[string]any) (RegistryEntry, error) {
	_, hasAlias := item["alias"]
	if len(item) != len(registryEntryKeys)+boolCount(hasAlias) {
		return RegistryEntry{}, violation(ErrInvalidRecord, "vaults", "fields")
	}
	for _, name := range registryEntryKeys {
		if _, ok := item[name]; !ok {
			return RegistryEntry{}, violation(ErrInvalidRecord, name, "missing")
		}
	}
	var entry RegistryEntry
	vaultBytes, ok := byteString(item["vault"])
	if !ok || len(vaultBytes) != 32 {
		return RegistryEntry{}, violation(ErrInvalidRecord, "vault", "length")
	}
	copy(entry.Vault[:], vaultBytes)
	head, ok := item["head"].(string)
	if !ok {
		return RegistryEntry{}, violation(ErrInvalidRecord, "head", "type")
	}
	entry.Head = head
	if hasAlias {
		alias, ok := item["alias"].(string)
		if !ok {
			return RegistryEntry{}, violation(ErrInvalidRecord, "alias", "type")
		}
		entry.Alias = alias
	}
	return entry, nil
}

func checkRegistryKeys(object map[string]any) error {
	_, hasDefault := object["default"]
	expected := len(registryKeys)
	if !hasDefault {
		expected--
	}
	if len(object) != expected {
		return violation(ErrInvalidRecord, "record", "fields")
	}
	for _, name := range registryKeys {
		if name == "default" && !hasDefault {
			continue
		}
		if _, ok := object[name]; !ok {
			return violation(ErrInvalidRecord, name, "missing")
		}
	}
	return nil
}

func validateRegistry(record RegistryRecord) error {
	if record.SchemaVersion != SchemaVersion {
		return violation(ErrInvalidRecord, "schemaVersion", "unsupported")
	}
	if len(record.Vaults) == 0 || len(record.Vaults) > MaxRegistryVaults {
		return violation(ErrInvalidRecord, "vaults", "length")
	}
	vaults := make(map[[32]byte]struct{}, len(record.Vaults))
	heads := make(map[string]struct{}, len(record.Vaults))
	aliases := make(map[string]struct{}, len(record.Vaults))
	for _, entry := range record.Vaults {
		if allZero(entry.Vault[:]) {
			return violation(ErrInvalidRecord, "vault", "zero")
		}
		if _, ok := vaults[entry.Vault]; ok {
			return violation(ErrInvalidRecord, "vault", "duplicate")
		}
		vaults[entry.Vault] = struct{}{}
		if err := validateHeadPath(entry.Head); err != nil {
			return err
		}
		if _, ok := heads[entry.Head]; ok {
			return violation(ErrInvalidRecord, "head", "duplicate")
		}
		heads[entry.Head] = struct{}{}
		if entry.Alias == "" {
			continue
		}
		if err := ValidateAlias(entry.Alias); err != nil {
			return err
		}
		if _, ok := aliases[entry.Alias]; ok {
			return violation(ErrInvalidRecord, "alias", "duplicate")
		}
		aliases[entry.Alias] = struct{}{}
	}
	if record.Default != ([32]byte{}) {
		if _, ok := vaults[record.Default]; !ok {
			return violation(ErrInvalidRecord, "default", "vault")
		}
	}
	return nil
}

func RegistryEntryLayout(entry RegistryEntry) (KeyLayout, error) {
	collection, rkey, err := DecodeHeadPath(entry.Head)
	if err != nil {
		return "", err
	}
	if collection != HeadNSID {
		return "", violation(ErrInvalidRecord, "head", "collection")
	}
	layout, keyVault, err := SplitHeadRKey(rkey)
	if err != nil {
		return "", violation(ErrInvalidRecord, "head", "rkey")
	}
	if layout == KeyLayoutExtra && keyVault != entry.Vault {
		return "", violation(ErrInvalidRecord, "head", "vault")
	}
	return layout, nil
}

func validateHeadPath(head string) error {
	_, _, err := DecodeHeadPath(head)
	return err
}

func DecodeHeadPath(head string) (string, string, error) {
	if len(head) == 0 || len(head) > MaxHeadPathBytes {
		return "", "", violation(ErrInvalidRecord, "head", "length")
	}
	parts := strings.Split(head, "/")
	if len(parts) != 2 {
		return "", "", violation(ErrInvalidRecord, "head", "form")
	}
	if !validCollection(parts[0]) {
		return "", "", violation(ErrInvalidRecord, "head", "collection")
	}
	if !validRecordKey(parts[1]) {
		return "", "", violation(ErrInvalidRecord, "head", "rkey")
	}
	return parts[0], parts[1], nil
}

func validCollection(collection string) bool {
	if len(collection) == 0 || len(collection) > 317 {
		return false
	}
	segments := strings.Split(collection, ".")
	if len(segments) < 3 {
		return false
	}
	for _, segment := range segments {
		if len(segment) == 0 || len(segment) > 63 {
			return false
		}
		for index := range len(segment) {
			character := segment[index]
			letter := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
			digit := character >= '0' && character <= '9'
			if letter || (index != 0 && (digit || character == '-')) {
				continue
			}
			return false
		}
	}
	return true
}

func validRecordKey(key string) bool {
	if len(key) == 0 || len(key) > maxRKeyBytes {
		return false
	}
	for index := range len(key) {
		character := key[index]
		alphanumeric := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9'
		if !alphanumeric && !strings.ContainsRune("._~:-", rune(character)) {
			return false
		}
	}
	return true
}

func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}
