package service

import (
	"context"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
)

func publicationRegistryConfig(
	repository *atprotoMaterialRepository,
	session *atproto.Session,
) PublicationRegistryConfig {
	return PublicationRegistryConfig{DID: atprotoMaterialDID, Session: session, Reader: repository.reader()}
}

func publicationRegistrySession() *atproto.Session {
	return &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.RequestedLoginScopes()}
}

func publicationWithoutRegistryScope() *atproto.Session {
	return &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()}
}

func TestReadPublishedRegistryVerifiesTheIndexedVault(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))

	registry, err := ReadPublishedRegistry(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, RegistryVerified, registry.Status)
	require.Len(t, registry.Vaults, 1)
	assert.Equal(t, binding.Vault, registry.Vaults[0].Vault)
	assert.Equal(t, atprotoMaterialHeadURI(), registry.Vaults[0].Head)
	assert.Empty(t, registry.Vaults[0].Alias)
	assert.Equal(t, 0, repository.uploadCount())
	assert.Equal(t, 0, repository.applyCount())
}

func TestReadPublishedRegistryKeepsAnUngrantedRegistryApartFromAnAbsentOne(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	withoutRecord := newATProtoMaterialRepository(t, atprotoMaterialDID)
	withoutRecord.setRecords(t, atprotoMaterialGenesisRecords(t, binding))
	absent, err := ReadPublishedRegistry(
		ctx,
		publicationRegistryConfig(withoutRecord, publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, RegistryAbsent, absent.Status)
	assert.Empty(t, absent.Vaults)

	withoutGrant := newATProtoMaterialRepository(t, atprotoMaterialDID)
	withoutGrant.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))
	unavailable, err := ReadPublishedRegistry(
		ctx,
		publicationRegistryConfig(withoutGrant, publicationWithoutRegistryScope()),
	)
	require.NoError(t, err)
	assert.Equal(t, RegistryUnavailable, unavailable.Status)
	assert.Empty(t, unavailable.Vaults)
	assert.NotEqual(t, absent.Status, unavailable.Status)

	present, err := ReadPublishedRegistry(
		ctx,
		publicationRegistryConfig(newATProtoMaterialRepository(
			t,
			atprotoMaterialDID,
		), publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, RegistryAbsent, present.Status)
}

func TestResolvePublishedVaultUsesTheRegistryOnlyWhenItVerifies(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	verified := newATProtoMaterialRepository(t, atprotoMaterialDID)
	verified.setRecords(t, atprotoMaterialRegistryRecords(t, binding, "main"))
	resolved, err := ResolvePublishedVault(
		ctx,
		publicationRegistryConfig(verified, publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutOriginal, resolved.KeyLayout)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
	require.Len(t, resolved.Registry.Vaults, 1)
	assert.Equal(t, "main", resolved.Registry.Vaults[0].Alias)

	absent := newATProtoMaterialRepository(t, atprotoMaterialDID)
	absent.setRecords(t, atprotoMaterialGenesisRecords(t, binding))
	resolved, err = ResolvePublishedVault(ctx, publicationRegistryConfig(absent, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutOriginal, resolved.KeyLayout)
	assert.Equal(t, RegistryAbsent, resolved.Registry.Status)
	assert.Empty(t, resolved.Registry.Vaults)

	unavailable := newATProtoMaterialRepository(t, atprotoMaterialDID)
	unavailable.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))
	resolved, err = ResolvePublishedVault(
		ctx,
		publicationRegistryConfig(unavailable, publicationWithoutRegistryScope()),
	)
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, RegistryUnavailable, resolved.Registry.Status)
	assert.Empty(t, resolved.Registry.Vaults)

	corrupt := newATProtoMaterialRepository(t, atprotoMaterialDID)
	corrupt.setRecords(t, atprotoMaterialRegistryRecordsWithEntry(
		t,
		binding,
		func(entry *publication.RegistryEntry) {
			entry.Head = publication.HeadNSID + "/current"
		},
	))
	resolved, err = ResolvePublishedVault(ctx, publicationRegistryConfig(corrupt, publicationRegistrySession()))
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "registry_head")
	assert.Equal(t, PublishedVault{}, resolved)
}

func TestResolvePublishedVaultCarriesTheExtraLayout(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	binding.Vault = [32]byte{0x64, 0x73}
	binding.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, binding)
	headKey, err := binding.KeyLayout.HeadRKey(binding.Vault)
	require.NoError(t, err)
	snapshotKey, err := binding.KeyLayout.SnapshotRKey(binding.Vault, "0000000000000000")
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey}] =
		records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshotKey}] =
		records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	delete(records, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: binding.Vault, Head: publication.HeadNSID + "/" + headKey,
	}})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(
		ctx,
		publicationRegistryConfig(repository, publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutExtra, resolved.KeyLayout)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
}

func TestResolvePublishedVaultRefusesAPublicationWithoutAHead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	headless := newATProtoMaterialRepository(t, atprotoMaterialDID)
	records := atprotoMaterialGenesisRecords(t, binding)
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	headless.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(headless, publicationRegistrySession()))
	require.ErrorIs(t, err, ErrPublicationHeadAbsent)
	assert.Equal(t, PublishedVault{}, resolved)

	empty := newATProtoMaterialRepository(t, atprotoMaterialDID)
	empty.setRecords(t, map[atproto.RecordKey][]byte{})
	resolved, err = ResolvePublishedVault(ctx, publicationRegistryConfig(empty, publicationRegistrySession()))
	require.ErrorIs(t, err, ErrPublicationHeadAbsent)
	assert.Equal(t, PublishedVault{}, resolved)
}

func TestReadPublishedRegistryRefusesARegistryItCannotVerify(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	otherDID := "did:plc:zyxwvutsrqponmlkjihgfedc"
	entryVault := binding.Vault
	cases := []struct {
		name    string
		reason  string
		records func(t *testing.T) map[atproto.RecordKey][]byte
	}{
		{
			name:   "record at another key",
			reason: "registry_key",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				records := atprotoMaterialRegistryRecords(t, binding, "")
				record := records[atprotoMaterialRegistryKey()]
				delete(records, atprotoMaterialRegistryKey())
				records[atproto.RecordKey{Collection: publication.RegistryNSID, RKey: "current"}] = record
				return records
			},
		},
		{
			name:   "record that does not verify against its own bytes",
			reason: "registry_round_trip",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				records := atprotoMaterialGenesisRecords(t, binding)
				records[atprotoMaterialRegistryKey()] = atprotoMaterialBareRegistryRecord(t)
				return records
			},
		},
		{
			name:   "entry naming another repository",
			reason: "registry_round_trip",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				record, err := atprototest.BuildRecord(
					publication.RegistryNSID,
					materialRegistryKey,
					map[string]any{
						"schemaVersion": publication.SchemaVersion,
						"vaults": []any{map[string]any{
							"vault": entryVault[:],
							"head":  "at://" + otherDID + "/" + publication.HeadNSID + "/" + materialHeadKey,
						}},
					},
				)
				require.NoError(t, err)
				records := atprotoMaterialGenesisRecords(t, binding)
				records[atprotoMaterialRegistryKey()] = record.Data
				return records
			},
		},
		{
			name:   "entry naming a head at another key",
			reason: "registry_head",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				return atprotoMaterialRegistryRecordsWithEntry(t, binding, func(entry *publication.RegistryEntry) {
					entry.Head = publication.HeadNSID + "/current"
				})
			},
		},
		{
			name:   "entry naming another collection",
			reason: "registry_head",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				return atprotoMaterialRegistryRecordsWithEntry(t, binding, func(entry *publication.RegistryEntry) {
					entry.Head = publication.SnapshotNSID + "/" + materialHeadKey
				})
			},
		},
		{
			name:   "entry naming a different vault than the head",
			reason: "registry_vault",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				return atprotoMaterialRegistryRecordsWithEntry(t, binding, func(entry *publication.RegistryEntry) {
					entry.Vault = [32]byte{9, 9, 9}
				})
			},
		},
		{
			name:   "registry without a published head",
			reason: "registry_head",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				records := atprotoMaterialRegistryRecords(t, binding, "")
				delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
				return records
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, testCase.records(t))
			registry, err := ReadPublishedRegistry(
				ctx,
				publicationRegistryConfig(repository, publicationRegistrySession()),
			)
			requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, testCase.reason)
			assert.Equal(t, PublishedRegistry{}, registry)
			assert.Equal(t, 0, repository.applyCount())
		})
	}
}

func TestReadPublishedRegistryCannotVerifyTwoEntriesAgainstOneHead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	vault := binding.Vault
	head := atprotoMaterialHeadURI()
	record, err := atprototest.BuildRecord(
		publication.RegistryNSID,
		materialRegistryKey,
		map[string]any{
			"schemaVersion": publication.SchemaVersion,
			"vaults": []any{
				map[string]any{"vault": vault[:], "head": head},
				map[string]any{"vault": []byte{7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
					7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}, "head": head},
			},
		},
	)
	require.NoError(t, err)
	records := atprotoMaterialGenesisRecords(t, binding)
	records[atprotoMaterialRegistryKey()] = record.Data

	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	registry, err := ReadPublishedRegistry(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "registry_round_trip")
	assert.Empty(t, registry.Vaults)
	assert.Equal(t, 0, repository.applyCount())
}

func TestReadPublishedRegistryRefusesAnUnboundIdentityOrScopeSet(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))
	otherDID := "did:plc:zyxwvutsrqponmlkjihgfedc"

	for _, test := range []struct {
		name   string
		config PublicationRegistryConfig
		class  error
	}{
		{name: "session-account-differs", config: PublicationRegistryConfig{
			DID:     atprotoMaterialDID,
			Session: &atproto.Session{DID: otherDID, Scopes: atproto.RequestedLoginScopes()},
			Reader:  repository.reader(),
		}, class: ErrPublicationRegistryIdentity},
		{name: "document-id-differs", config: PublicationRegistryConfig{
			DID: atprotoMaterialDID, Session: publicationRegistrySession(), Reader: repository.readerFor(otherDID),
		}, class: ErrPublicationRegistryIdentity},
		{name: "incomplete-configuration", config: PublicationRegistryConfig{
			DID: atprotoMaterialDID, Session: nil, Reader: repository.reader(),
		}, class: ErrPublicationRegistryInput},
	} {
		t.Run(test.name, func(t *testing.T) {
			registry, err := ReadPublishedRegistry(ctx, test.config)
			require.ErrorIs(t, err, test.class)
			assert.Equal(t, PublishedRegistry{}, registry)
		})
	}

	withoutPublicationScopes := &atproto.Session{
		DID:    atprotoMaterialDID,
		Scopes: []string{"atproto", "repo:" + publication.RegistryNSID},
	}
	registry, err := ReadPublishedRegistry(ctx, PublicationRegistryConfig{
		DID:     atprotoMaterialDID,
		Session: withoutPublicationScopes,
		Reader:  repository.reader(),
	})
	require.ErrorIs(t, err, atproto.ErrInsufficientPublicationScope)
	assert.Equal(t, PublishedRegistry{}, registry)
}

func atprotoMaterialRegistryRecords(
	t *testing.T,
	binding publicationstate.Binding,
	alias string,
) map[atproto.RecordKey][]byte {
	t.Helper()
	records := atprotoMaterialGenesisRecords(t, binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: binding.Vault,
		Head:  atprotoMaterialHeadURI(),
		Alias: alias,
	}})
	return records
}

func atprotoMaterialRegistryRecordsWithEntry(
	t *testing.T,
	binding publicationstate.Binding,
	mutate func(*publication.RegistryEntry),
) map[atproto.RecordKey][]byte {
	t.Helper()
	entry := publication.RegistryEntry{Vault: binding.Vault, Head: atprotoMaterialHeadURI()}
	mutate(&entry)
	records := atprotoMaterialGenesisRecords(t, binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{entry})
	return records
}

func atprotoMaterialRegistryRecord(
	t *testing.T,
	entries []publication.RegistryEntry,
) []byte {
	t.Helper()
	encoded, err := publication.EncodeRegistry(publication.RegistryRecord{
		SchemaVersion: publication.SchemaVersion,
		Vaults:        entries,
	})
	require.NoError(t, err)
	return encoded
}

func atprotoMaterialBareRegistryRecord(t *testing.T) []byte {
	t.Helper()
	record, err := atprototest.BuildRecord(
		publication.RegistryNSID,
		materialRegistryKey,
		map[string]any{"schemaVersion": publication.SchemaVersion},
	)
	require.NoError(t, err)
	return record.Data
}

func atprotoMaterialRegistryKey() atproto.RecordKey {
	return atproto.RecordKey{Collection: publication.RegistryNSID, RKey: materialRegistryKey}
}

func atprotoMaterialHeadURI() string {
	return publication.HeadNSID + "/" + materialHeadKey
}

func TestResolvePublishedVaultLeavesAmbiguousHeadFallbackUnselected(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x65, 0x74}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}

	for name, mutate := range map[string]func(map[atproto.RecordKey][]byte){
		"self-and-extra": func(map[atproto.RecordKey][]byte) {},
		"extra-only": func(caseRecords map[atproto.RecordKey][]byte) {
			delete(caseRecords, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
			delete(caseRecords, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			caseRecords := make(map[atproto.RecordKey][]byte, len(records))
			maps.Copy(caseRecords, records)
			mutate(caseRecords)
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, caseRecords)
			resolved, err := ResolvePublishedVault(
				ctx, publicationRegistryConfig(repository, publicationRegistrySession()),
			)
			require.NoError(t, err)
			assert.Equal(t, [32]byte{}, resolved.Vault)
			assert.Equal(t, RegistryAbsent, resolved.Registry.Status)
		})
	}
}

func TestResolvePublishedVaultReturnsTheWholeVerifiedRegistry(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x66, 0x75}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{
		{Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf},
		{Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead},
	})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, [32]byte{}, resolved.Vault)
	assert.Equal(t, publication.KeyLayout(""), resolved.KeyLayout)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
	assert.Len(t, resolved.Registry.Vaults, 2)
}

func TestReadPublishedRegistryRefusesABadExtraHeadReference(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	binding.Vault = [32]byte{0x69, 0x78}
	binding.KeyLayout = publication.KeyLayoutExtra
	headKey, err := binding.KeyLayout.HeadRKey(binding.Vault)
	require.NoError(t, err)
	snapshotKey, err := binding.KeyLayout.SnapshotRKey(binding.Vault, "0000000000000000")
	require.NoError(t, err)
	base := atprotoMaterialGenesisRecords(t, binding)
	base[atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey}] =
		base[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	base[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshotKey}] =
		base[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	delete(base, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	delete(base, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})

	foreign, err := publication.KeyLayoutExtra.HeadRKey([32]byte{0x6a, 0x79})
	require.NoError(t, err)
	for name, entry := range map[string]publication.RegistryEntry{
		"missing": {Vault: binding.Vault, Head: publication.HeadNSID + "/" + headKey},
		"foreign": {Vault: binding.Vault, Head: publication.HeadNSID + "/" + foreign},
	} {
		t.Run(name, func(t *testing.T) {
			records := make(map[atproto.RecordKey][]byte, len(base)+1)
			maps.Copy(records, base)
			if name == "missing" {
				delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey})
			}
			records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(
				t, []publication.RegistryEntry{entry},
			)
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, records)
			_, err := ReadPublishedRegistry(
				ctx, publicationRegistryConfig(repository, publicationRegistrySession()),
			)
			requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "registry_head")
		})
	}
}

func TestResolvePublishedVaultDoesNotInferFromAnIncompleteRegistry(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x7a, 0x89}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf,
	}})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, [32]byte{}, resolved.Vault)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
	assert.Len(t, resolved.Registry.Vaults, 1)
}

func TestResolvePublishedVaultUsesTheRegistryDefault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x7d, 0x8c}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{
		{Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf},
		{Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead},
	})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	// Re-encode the registry with the extra vault as the default.
	record, err := publication.DecodeRegistry(records[atprotoMaterialRegistryKey()])
	require.NoError(t, err)
	record.Default = extra.Vault
	encoded, err := publication.EncodeRegistry(record)
	require.NoError(t, err)
	records[atprotoMaterialRegistryKey()] = encoded
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, extra.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutExtra, resolved.KeyLayout)
}
