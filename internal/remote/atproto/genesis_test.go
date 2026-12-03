package atproto

import (
	"context"
	"errors"
	"io"
	"net/url"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
)

func newGenesisPreflightRepository(t *testing.T) (*atprototest.MemoryPDS, RevisionReader) {
	t.Helper()
	key, err := atprototest.NewSigningKey()
	require.NoError(t, err)
	pds, err := atprototest.NewMemoryPDS(testDID, key)
	require.NoError(t, err)
	method := pds.VerificationMethod()
	return pds, RevisionReader{
		Transport: pds, DIDDocumentID: testDID,
		VerificationMethods: []VerificationMethod{
			{
				ID:                 method.ID,
				Type:               method.Type,
				Controller:         method.Controller,
				PublicKeyMultibase: method.PublicKeyMultibase,
			},
		},
	}
}

func seedGenesisRecord(t *testing.T, pds *atprototest.MemoryPDS, collection, rkey string) {
	t.Helper()
	body := []byte(
		`{"repo":"` + testDID + `","swapCommit":"` + pds.CurrentRevision().CommitCID.String() + `","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"` + collection + `","rkey":"` + rkey + `","value":{"$type":"` + collection + `","probe":"genesis"}}]}`,
	)
	status, _, err := pds.Do(
		context.Background(),
		"POST",
		"com.atproto.repo.applyWrites",
		nil,
		body,
		"application/json",
	)
	require.NoError(t, err)
	require.Equal(t, 200, status)
}

func TestGenesisPreflightAllowsRecordsFromOtherApplications(t *testing.T) {
	ctx := context.Background()
	pds, reader := newGenesisPreflightRepository(t)
	seedGenesisRecord(t, pds, "app.bsky.actor.profile", "self")
	seedGenesisRecord(t, pds, "com.example.thirdparty.note", "3foreignrecord")
	revision, err := reader.Read(ctx, testDID)
	require.NoError(t, err)
	require.Len(t, revision.Membership(), 2)
	layout, err := PreflightPublicationLayout(ctx, reader, pds, testDID, [32]byte{0x01})
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutOriginal, layout)
}

func TestGenesisPreflightRefusesRetiredV1Collections(t *testing.T) {
	for _, collection := range []string{
		VaultHeadNSID, VaultControlNSID, VaultSnapshotNSID, VaultPolicyNSID,
		VaultCertificateNSID, VaultCheckpointNSID, VaultAttestationNSID,
	} {
		t.Run(collection, func(t *testing.T) {
			ctx := context.Background()
			pds, reader := newGenesisPreflightRepository(t)
			seedGenesisRecord(t, pds, collection, "self")
			_, err := PreflightPublicationLayout(ctx, reader, pds, testDID, [32]byte{0x01})
			require.ErrorIs(t, err, ErrDottiePublicationPresent)
			assert.NotErrorIs(t, err, ErrGenesisPreflightUnavailable)
		})
	}
}

type unavailableRevisionTransport struct{}

func (unavailableRevisionTransport) Do(
	context.Context,
	string,
	string,
	url.Values,
	[]byte,
	string,
) (int, []byte, error) {
	return 0, nil, errors.New("synthetic revision transport failure")
}

func (unavailableRevisionTransport) OpenStream(context.Context, string, url.Values) (int, io.ReadCloser, error) {
	return 0, nil, errors.New("synthetic revision transport failure")
}

func TestGenesisPreflightRefusesAnUnreadableRepository(t *testing.T) {
	transport := unavailableRevisionTransport{}
	reader := RevisionReader{Transport: transport, DIDDocumentID: testDID}
	_, err := PreflightPublicationLayout(context.Background(), reader, transport, testDID, [32]byte{0x01})
	require.ErrorIs(t, err, ErrGenesisPreflightUnavailable)
	assert.NotErrorIs(t, err, ErrDottiePublicationPresent)
}

func seedGenesisValue(
	t *testing.T,
	pds *atprototest.MemoryPDS,
	collection, rkey string,
	encoded []byte,
) {
	t.Helper()
	value, err := publication.RecordToJSON(encoded)
	require.NoError(t, err)
	body := []byte(
		`{"repo":"` + testDID + `","swapCommit":"` + pds.CurrentRevision().CommitCID.String() +
			`","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"` + collection +
			`","rkey":"` + rkey + `","value":` + string(value) + `}]}`,
	)
	status, _, err := pds.Do(
		context.Background(),
		"POST",
		"com.atproto.repo.applyWrites",
		nil,
		body,
		"application/json",
	)
	require.NoError(t, err)
	require.Equal(t, 200, status)
}

func genesisHead(t *testing.T, vault [32]byte) []byte {
	t.Helper()
	digest, err := multihash.Sum([]byte("head snapshot"), multihash.SHA2_256, -1)
	require.NoError(t, err)
	encoded, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: vault,
		SnapshotCID: cid.NewCidV1(cid.DagCBOR, digest).Bytes(),
	})
	require.NoError(t, err)
	return encoded
}

func TestPreflightPublicationLayoutSelectsTheNextLayout(t *testing.T) {
	ctx := context.Background()
	vaultA := [32]byte{0x11, 0x22}
	vaultB := [32]byte{0x33, 0x44}

	empty, emptyReader := newGenesisPreflightRepository(t)
	layout, err := PreflightPublicationLayout(ctx, emptyReader, empty, testDID, vaultA)
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutOriginal, layout)

	original, originalReader := newGenesisPreflightRepository(t)
	seedGenesisValue(t, original, publication.HeadNSID, publication.HeadRKeySelf, genesisHead(t, vaultA))
	layout, err = PreflightPublicationLayout(ctx, originalReader, original, testDID, vaultB)
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutExtra, layout)
	_, err = PreflightPublicationLayout(ctx, originalReader, original, testDID, vaultA)
	require.ErrorIs(t, err, ErrDottieVaultPresent)

	extra := atprotoExtraHeadKey(t, vaultB)
	extraOnly, extraReader := newGenesisPreflightRepository(t)
	seedGenesisValue(t, extraOnly, publication.HeadNSID, extra, genesisHead(t, vaultB))
	_, err = PreflightPublicationLayout(ctx, extraReader, extraOnly, testDID, vaultB)
	require.ErrorIs(t, err, ErrDottieVaultPresent)
	_, err = PreflightPublicationLayout(ctx, extraReader, extraOnly, testDID, vaultA)
	require.ErrorIs(t, err, ErrDottiePublicationAmbiguous)
}

func atprotoExtraHeadKey(t *testing.T, vault [32]byte) string {
	t.Helper()
	key, err := publication.KeyLayoutExtra.HeadRKey(vault)
	require.NoError(t, err)
	return key
}

func TestPreflightPublicationLayoutRefusesHeadlessV2StateAsAmbiguous(t *testing.T) {
	for _, collection := range []string{publication.SnapshotNSID, publication.RegistryNSID} {
		t.Run(collection, func(t *testing.T) {
			ctx := context.Background()
			pds, reader := newGenesisPreflightRepository(t)
			seedGenesisRecord(t, pds, collection, "0000000000000000")
			_, err := PreflightPublicationLayout(ctx, reader, pds, testDID, [32]byte{0x01})
			require.ErrorIs(t, err, ErrDottiePublicationAmbiguous)
			assert.NotErrorIs(t, err, ErrDottiePublicationPresent)
		})
	}
}
