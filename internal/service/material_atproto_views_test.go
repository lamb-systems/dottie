package service

import (
	"context"
	"encoding/hex"
	"maps"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
)

func TestMaterialATProtoRefusesRepositoryViews(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	type viewCase struct {
		name      string
		reason    string
		records   func(t *testing.T) map[atproto.RecordKey][]byte
		servedCAR func(t *testing.T, repository *atprotoMaterialRepository) []byte
	}
	snapshotKey := func(t *testing.T, sequence uint64) atproto.RecordKey {
		t.Helper()
		key, err := publication.SequenceKey(sequence)
		require.NoError(t, err)
		return atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: key}
	}
	headKey := atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}
	cases := []viewCase{
		{name: "missing-head", reason: "head", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			delete(genesis, headKey)
			return genesis
		}},
		{name: "head-without-snapshot", reason: "snapshot", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			delete(genesis, snapshotKey(t, 0))
			return genesis
		}},
		{name: "broken-chain", reason: "chain", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			first, _ := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x71}, 0, nil)
			firstCID, err := publication.RecordCID(first)
			require.NoError(t, err)
			third, head := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x73}, 2, firstCID)
			return map[atproto.RecordKey][]byte{snapshotKey(t, 0): first, snapshotKey(t, 2): third, headKey: head}
		}},
		{name: "parent-mismatch", reason: "chain", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			first, firstHead := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x74}, 0, nil)
			detached, err := publication.RecordCID(firstHead)
			require.NoError(t, err)
			second, head := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x75}, 1, detached)
			return map[atproto.RecordKey][]byte{snapshotKey(t, 0): first, snapshotKey(t, 1): second, headKey: head}
		}},
		{name: "foreign-vault", reason: "vault", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			foreign := binding
			foreign.Vault = [32]byte{0x91, 0x92, 0x93}
			return atprotoMaterialGenesisRecords(t, foreign)
		}},
		{name: "wrong-snapshot-key", reason: "record_key", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			snapshotRecord, headRecord := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x76}, 0, nil)
			return map[atproto.RecordKey][]byte{
				{Collection: publication.SnapshotNSID, RKey: "self"}: snapshotRecord,
				headKey: headRecord,
			}
		}},
		{name: "unexpected-head-key", reason: "head_key", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			records := make(map[atproto.RecordKey][]byte, len(genesis)+1)
			maps.Copy(records, genesis)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: "current"}] = records[headKey]
			return records
		}},
		{
			name:   "extra-head-vault-mismatch",
			reason: "head_key",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				genesis := atprotoMaterialGenesisRecords(t, binding)
				records := make(map[atproto.RecordKey][]byte, len(genesis)+1)
				maps.Copy(records, genesis)
				third := binding
				third.Vault = [32]byte{0x94, 0x95, 0x96}
				foreignKey, err := publication.KeyLayoutExtra.HeadRKey([32]byte{0x97, 0x98})
				require.NoError(t, err)
				thirdHead := atprotoMaterialGenesisRecords(t, third)[headKey]
				records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: foreignKey}] = thirdHead
				return records
			},
		},
		{name: "hostile-car", reason: "revision", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			return atprotoMaterialGenesisRecords(t, binding)
		}, servedCAR: func(t *testing.T, repository *atprotoMaterialRepository) []byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			targetCID, err := publication.RecordCID(genesis[snapshotKey(t, 0)])
			require.NoError(t, err)
			identifier, err := cid.Cast(targetCID)
			require.NoError(t, err)
			replacementCandidate := materialTestCandidate(
				t,
				binding,
				[16]byte{0x51, 0x79},
				0,
				nil,
				[]byte("synthetic shadow payload"),
			)
			return atprotoMaterialTamperSnapshot(t, repository.car(), identifier, replacementCandidate.SnapshotRecord)
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, testCase.records(t))
			transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)
			if testCase.servedCAR != nil {
				repository.serveCar(t, testCase.servedCAR(t, repository))
			}
			view, err := transport.ReadView(ctx)
			requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, testCase.reason)
			assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)
			assert.Equal(t, 0, repository.uploadCount())
			assert.Equal(t, 0, repository.applyCount())
		})
	}

	for _, collection := range []string{
		atproto.VaultHeadNSID, atproto.VaultControlNSID, atproto.VaultSnapshotNSID,
		atproto.VaultPolicyNSID, atproto.VaultCertificateNSID, atproto.VaultCheckpointNSID, atproto.VaultAttestationNSID,
	} {
		t.Run("legacy-"+collection, func(t *testing.T) {
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			records := atprotoMaterialGenesisRecords(t, binding)
			legacy, err := atprototest.BuildRecord(collection, "self", map[string]any{"schemaVersion": int64(1)})
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: collection, RKey: "self"}] = legacy.Data
			repository.setRecords(t, records)
			transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)
			view, viewErr := transport.ReadView(ctx)
			requireATProtoMaterialRefusal(t, viewErr, ErrATProtoMaterialView, "legacy_profile")
			assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)

			empty := newATProtoMaterialRepository(t, atprotoMaterialDID)
			empty.setRecords(t, map[atproto.RecordKey][]byte{
				{Collection: collection, RKey: "self"}: legacy.Data,
			})
			emptyTransport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, empty)
			emptyView, emptyErr := emptyTransport.ReadView(ctx)
			requireATProtoMaterialRefusal(t, emptyErr, ErrATProtoMaterialView, "legacy_profile")
			assert.Equal(t, publicationstate.SuppliedRepositoryView{}, emptyView)
		})
	}
}

func TestMaterialATProtoRefusesTamperedCarWithoutShadowRead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	genesis := atprotoMaterialGenesisRecords(t, binding)
	repository.setRecords(t, genesis)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	committed, err := publication.RecordCID(genesis[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: key}])
	require.NoError(t, err)
	identifier, err := cid.Cast(committed)
	require.NoError(t, err)
	substitute := materialTestCandidate(
		t,
		binding,
		[16]byte{0x51, 0x7a},
		0,
		nil,
		[]byte("synthetic substitute payload"),
	)
	repository.serveCar(t, atprotoMaterialTamperSnapshot(t, repository.car(), identifier, substitute.SnapshotRecord))
	transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)

	view, readErr := transport.ReadView(ctx)
	requireATProtoMaterialRefusal(t, readErr, ErrATProtoMaterialView, "revision")
	require.ErrorIs(t, readErr, atproto.ErrUntrustedCar)
	assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)
	assert.Equal(t, 0, repository.uploadCount())
	assert.Equal(t, 0, repository.applyCount())
}

func TestMaterialATProtoRefusesRecordByteSubstitution(t *testing.T) {
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	snapshotRecord, headRecord := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x7b}, 0, nil)
	committed, err := publication.RecordCID(snapshotRecord)
	require.NoError(t, err)
	identifier, err := cid.Cast(committed)
	require.NoError(t, err)
	require.NoError(
		t,
		atprotoMaterialRoundTrip(
			atproto.ProvenRecord{CID: identifier.String(), Data: snapshotRecord},
			identifier.String(),
		),
	)

	substitute := materialTestCandidate(
		t,
		binding,
		[16]byte{0x51, 0x7c},
		0,
		nil,
		[]byte("synthetic substitute payload"),
	)
	require.Error(
		t,
		atprotoMaterialRoundTrip(
			atproto.ProvenRecord{CID: identifier.String(), Data: substitute.SnapshotRecord},
			identifier.String(),
		),
	)
	require.Error(
		t,
		atprotoMaterialRoundTrip(atproto.ProvenRecord{CID: identifier.String(), Data: headRecord}, identifier.String()),
	)
}

func TestMaterialATProtoKeepsUnrelatedCollectionsSeparate(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	genesis := atprotoMaterialGenesisRecords(t, binding)
	repository.setRecords(t, genesis)
	unrelated, err := atprototest.BuildRecord(
		"app.bsky.feed.post",
		"self",
		map[string]any{"text": "synthetic unrelated record"},
	)
	require.NoError(t, err)
	repository.commitRecord(t, atproto.RecordKey{Collection: "app.bsky.feed.post", RKey: "self"}, unrelated.Data)
	transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)

	view, err := transport.ReadView(ctx)
	require.NoError(t, err)
	assert.Equal(t, binding, view.Origin)
	assert.Equal(t, publicationstate.ViewScopeWholeRepository, view.Scope)
	assert.Nil(t, view.SuppliedContext.Policy)
	assert.Equal(t, genesis[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}], view.Head)
	require.Len(t, view.Snapshots, 1)
	assert.Equal(
		t,
		genesis[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: view.Snapshots[0].Key}],
		view.Snapshots[0].Raw,
	)
}

func TestMaterialATProtoReadsEachLayoutFromSharedCollections(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x62, 0x71}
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
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	sequenceKey, err := publication.SequenceKey(0)
	require.NoError(t, err)
	originalView, err := newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, originalView.Snapshots, 1)
	assert.Equal(t, original, originalView.Origin)
	assert.Equal(t, sequenceKey, originalView.Snapshots[0].Key)
	originalHead, err := publication.DecodeHead(originalView.Head)
	require.NoError(t, err)
	assert.Equal(t, original.Vault, originalHead.Vault)

	extraView, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, extraView.Snapshots, 1)
	assert.Equal(t, extra, extraView.Origin)
	assert.Equal(t, sequenceKey, extraView.Snapshots[0].Key)
	extraHead, err := publication.DecodeHead(extraView.Head)
	require.NoError(t, err)
	assert.Equal(t, extra.Vault, extraHead.Vault)
}

func TestMaterialATProtoVerifiesRegistryEntriesForBothLayouts(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x63, 0x72}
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
	extraHeadKey, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	encoded, err := publication.EncodeRegistry(publication.RegistryRecord{
		SchemaVersion: publication.SchemaVersion,
		Vaults: []publication.RegistryEntry{
			{Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf},
			{Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHeadKey},
		},
	})
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.RegistryNSID, RKey: materialRegistryKey}] = encoded
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	revision, err := repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err := atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	assert.Len(t, registry.Vaults, 2)
}

func TestMaterialATProtoRefusesTwoHeadsForOneVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	extraSnapshot, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	extraRecords := atprotoMaterialGenesisRecords(t, extra)
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: extraHead}] =
		extraRecords[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: extraSnapshot}] =
		extraRecords[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err = newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head_key")
}

func TestMaterialATProtoRefusesAHeadInTheOtherLayoutForTheSameVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	extraSnapshot, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	extraRecords := atprotoMaterialGenesisRecords(t, extra)
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: extraHead}] =
		extraRecords[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: extraSnapshot}] =
		extraRecords[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	delete(records, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err = newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head_key")
}

func TestMaterialATProtoReadsAnExtraChainAndIgnoresAnotherExtraVault(t *testing.T) {
	ctx := context.Background()
	extra := atprotoMaterialBinding(atprotoMaterialDID)
	extra.Vault = [32]byte{0x67, 0x76}
	extra.KeyLayout = publication.KeyLayoutExtra
	other := extra
	other.Vault = [32]byte{0x68, 0x77}
	records := atprotoMaterialGenesisRecords(t, atprotoMaterialBinding(atprotoMaterialDID))
	first, _ := atprotoMaterialRecords(t, extra, [16]byte{0x57, 0x61}, 0, nil)
	firstCID, err := publication.RecordCID(first)
	require.NoError(t, err)
	second, head := atprotoMaterialRecords(t, extra, [16]byte{0x57, 0x61}, 1, firstCID)
	snapshot0, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	snapshot1, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000001")
	require.NoError(t, err)
	headKey, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshot0}] = first
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshot1}] = second
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey}] = head
	for key, data := range atprotoMaterialGenesisRecords(t, other) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := other.KeyLayout.SnapshotRKey(other.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := other.KeyLayout.HeadRKey(other.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	view, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, view.Snapshots, 2)
	assert.Equal(t, "0000000000000000", view.Snapshots[0].Key)
	assert.Equal(t, "0000000000000001", view.Snapshots[1].Key)
}

func TestMaterialATProtoRefusesAHeadlessExtraSnapshotForTheBoundVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	extraSnapshot, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	extraRecords := atprotoMaterialGenesisRecords(t, extra)
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: extraSnapshot}] =
		extraRecords[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err = newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "snapshot_key")
}

func TestMaterialATProtoRefusesAnExtraBindingWhenSelfCarriesItsVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head_key")
}

func TestMaterialATProtoCreatesARegistryListingMixedHeads(t *testing.T) {
	ctx := context.Background()
	fixture := newATProtoMaterialFixture(t)
	extra := fixture.binding
	extra.Vault = [32]byte{0x75, 0x84}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, fixture.binding)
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
	fixture.repository.setRecords(t, records)
	revision, err := fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	outcome, err := fixture.transport.CreateRegistry(ctx, publicationstate.SuppliedContext{
		RepositoryRevision: revision.Rev(),
		RepositoryDigest:   []byte(revision.CommitCID()),
	}, MaterialRegistryRequest{Vault: fixture.binding.Vault})
	require.NoError(t, err)
	assert.Equal(t, MaterialRegistryCreated, outcome.Status)
	assert.Equal(t, 1, fixture.repository.applyCount())
	revision, err = fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err := atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	assert.Len(t, registry.Vaults, 2)
	assert.Equal(t, fixture.binding.Vault, registry.Default)
}

func TestMaterialATProtoExtraLayoutWritesExtraRKeys(t *testing.T) {
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	binding.Vault = [32]byte{0x31, 0x91}
	binding.KeyLayout = publication.KeyLayoutExtra
	fixture := newATProtoMaterialFixtureWithBinding(
		t, binding, newATProtoMaterialRepository(t, atprotoMaterialDID),
	)
	original := atprotoMaterialBinding(atprotoMaterialDID)
	fixture.repository.setRecords(t, atprotoMaterialGenesisRecords(t, original))
	proposal, result := fixture.publish(t)
	require.Equal(t, publicationstate.OutcomeCurrent, result.Outcome)
	bodies := fixture.repository.appliedBodies()
	require.NotEmpty(t, bodies)
	require.Len(t, bodies[0].Writes, 2)
	snapshotRKey, err := binding.KeyLayout.SnapshotRKey(binding.Vault, proposal.Batch.SnapshotKey)
	require.NoError(t, err)
	headRKey, err := binding.KeyLayout.HeadRKey(binding.Vault)
	require.NoError(t, err)
	vaultHex := hex.EncodeToString(binding.Vault[:])
	assert.Equal(t, "0000000000000000", proposal.Batch.SnapshotKey)
	assert.Equal(t, vaultHex+"-0000000000000000", bodies[0].Writes[0].RKey)
	assert.Equal(t, vaultHex, bodies[0].Writes[1].RKey)
	assert.Equal(t, snapshotRKey, bodies[0].Writes[0].RKey)
	assert.Equal(t, headRKey, bodies[0].Writes[1].RKey)

	assert.Equal(
		t,
		proposal.Batch.SnapshotRecord,
		fixture.repository.record(atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshotRKey}),
	)
	assert.Equal(
		t,
		proposal.Batch.HeadRecord,
		fixture.repository.record(atproto.RecordKey{Collection: publication.HeadNSID, RKey: headRKey}),
	)
	view, err := fixture.transport.ReadView(context.Background())
	require.NoError(t, err)
	require.Len(t, view.Snapshots, 1)
	assert.Equal(t, binding, view.Origin)
	assert.Equal(t, proposal.Batch.SnapshotKey, view.Snapshots[0].Key)
}

func TestMaterialATProtoRegistryAppendsTheExtraVault(t *testing.T) {
	original := newATProtoMaterialFixture(t)
	original.publish(t)
	extra := atprotoMaterialBinding(atprotoMaterialDID)
	extra.Vault = [32]byte{0x32, 0x92}
	extra.KeyLayout = publication.KeyLayoutExtra
	fixture := newATProtoMaterialFixtureWithBinding(t, extra, original.repository)
	_, result := fixture.publish(t)
	assert.Equal(t, MaterialRegistryUpdated, result.Registry.Status)
	revision, err := original.repository.reader().Read(context.Background(), atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err := atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	require.Len(t, registry.Vaults, 2)
	assert.Equal(t, original.binding.Vault, registry.Default)
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead,
	})
	registry.Default = extra.Vault
	encoded, err := publication.EncodeRegistry(registry)
	require.NoError(t, err)
	original.repository.commitRecord(t, atprotoMaterialRegistryKey(), encoded)
	third := atprotoMaterialBinding(atprotoMaterialDID)
	third.Vault = [32]byte{0x33, 0x93}
	third.KeyLayout = publication.KeyLayoutExtra
	thirdFixture := newATProtoMaterialFixtureWithBinding(t, third, original.repository)
	_, thirdResult := thirdFixture.publish(t)
	assert.Equal(t, MaterialRegistryUpdated, thirdResult.Registry.Status)
	revision, err = original.repository.reader().Read(context.Background(), atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err = atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	require.Len(t, registry.Vaults, 3)
	assert.Equal(t, extra.Vault, registry.Default)
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: original.binding.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf,
	})
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead,
	})
	thirdHead, err := third.KeyLayout.HeadRKey(third.Vault)
	require.NoError(t, err)
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: third.Vault, Head: publication.HeadNSID + "/" + thirdHead,
	})
}

func TestMaterialATProtoRefusesAnExtraViewOverAHeadlessOriginalSnapshot(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head")
}

func TestMaterialATProtoRegistryTreatsAnEmptyLocalAliasAsPresent(t *testing.T) {
	ctx := context.Background()
	fixture := newATProtoMaterialFixture(t)
	records := atprotoMaterialGenesisRecords(t, fixture.binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: fixture.binding.Vault,
		Head:  publication.HeadNSID + "/" + publication.HeadRKeySelf,
		Alias: "main",
	}})
	fixture.repository.setRecords(t, records)
	revision, err := fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	outcome, err := fixture.transport.CreateRegistry(ctx, publicationstate.SuppliedContext{
		RepositoryRevision: revision.Rev(),
		RepositoryDigest:   []byte(revision.CommitCID()),
	}, MaterialRegistryRequest{Vault: fixture.binding.Vault})
	require.NoError(t, err)
	assert.Equal(t, MaterialRegistryPresent, outcome.Status)
	assert.Equal(t, 0, fixture.repository.applyCount())
}

func TestMaterialATProtoRegistryRefusesAnAliasChange(t *testing.T) {
	ctx := context.Background()
	fixture := newATProtoMaterialFixture(t)
	records := atprotoMaterialGenesisRecords(t, fixture.binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: fixture.binding.Vault,
		Head:  publication.HeadNSID + "/" + publication.HeadRKeySelf,
		Alias: "main",
	}})
	fixture.repository.setRecords(t, records)
	revision, err := fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	outcome, err := fixture.transport.CreateRegistry(ctx, publicationstate.SuppliedContext{
		RepositoryRevision: revision.Rev(),
		RepositoryDigest:   []byte(revision.CommitCID()),
	}, MaterialRegistryRequest{Vault: fixture.binding.Vault, Alias: "other"})
	require.NoError(t, err)
	assert.Equal(t, MaterialRegistryConflict, outcome.Status)
	assert.Equal(t, 0, fixture.repository.applyCount())
}

func TestMaterialATProtoIgnoresAMalformedBareSnapshotForAnotherVault(t *testing.T) {
	ctx := context.Background()
	extra := atprotoMaterialBinding(atprotoMaterialDID)
	extra.Vault = [32]byte{0x7b, 0x8a}
	extra.KeyLayout = publication.KeyLayoutExtra
	other := atprotoMaterialBinding(atprotoMaterialDID)
	other.Vault = [32]byte{0x7c, 0x8b}
	records := atprotoMaterialGenesisRecords(t, atprotoMaterialBinding(atprotoMaterialDID))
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
		}
	}
	bare := atprotoMaterialGenesisRecords(t, other)[atproto.RecordKey{
		Collection: publication.SnapshotNSID, RKey: "0000000000000000",
	}]
	object, err := atdata.UnmarshalCBOR(bare)
	require.NoError(t, err)
	object["segments"] = "malformed"
	bare, err = atdata.MarshalCBOR(object)
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}] = bare
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	view, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, view.Snapshots, 1)
	assert.Equal(t, extra, view.Origin)
}

func TestMaterialATProtoOriginalViewRefusesRegistryWithoutAHead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, map[atproto.RecordKey][]byte{
		atprotoMaterialRegistryKey(): atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
			Vault: binding.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf,
		}}),
	})
	_, err := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head")
}
