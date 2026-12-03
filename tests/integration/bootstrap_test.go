package integration

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
)

const publicationAuditDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

type bootstrapPreflightPort struct {
	identity  atproto.Identity
	transport atproto.Transport
	order     *[]string
}

func (port bootstrapPreflightPort) Preflight(
	ctx context.Context,
	vault [32]byte,
) (publication.KeyLayout, error) {
	*port.order = append(*port.order, "preflight")
	return atproto.PreflightPublicationLayout(ctx, atproto.RevisionReader{
		Transport: port.transport, DIDDocumentID: port.identity.DIDDocumentID,
		VerificationMethods: append([]atproto.VerificationMethod(nil), port.identity.VerificationMethods...),
	}, port.transport, port.identity.DID, vault)
}

const bootstrapDeviceID = "coordinator-bootstrap-root"

type bootstrapFixture struct {
	coordinator *service.Coordinator
	store       *state.Store
	paths       platform.Paths
	pds         *atprototest.MemoryPDS
	reader      atproto.RevisionReader
	order       *[]string
}

func newBootstrapFixture(t *testing.T) *bootstrapFixture {
	t.Helper()
	root := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(root, "home"),
		ConfigHome: filepath.Join(root, "config"),
		StateHome: filepath.Join(
			root,
			"state",
		),
		CacheHome: filepath.Join(root, "cache"),
		DataHome:  filepath.Join(root, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	store, err := state.Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	repositoryKey, err := atprototest.NewSigningKey()
	require.NoError(t, err)
	pds, err := atprototest.NewMemoryPDS(publicationAuditDID, repositoryKey)
	require.NoError(t, err)
	method := pds.VerificationMethod()
	identity := atproto.Identity{
		DID: publicationAuditDID, DIDDocumentID: publicationAuditDID,
		VerificationMethods: []atproto.VerificationMethod{
			{
				ID:                 method.ID,
				Type:               method.Type,
				Controller:         method.Controller,
				PublicKeyMultibase: method.PublicKeyMultibase,
			},
		},
	}
	reader := atproto.RevisionReader{
		Transport: pds, DIDDocumentID: identity.DIDDocumentID, VerificationMethods: identity.VerificationMethods,
	}
	order := make([]string, 0, 2)
	coordinator, err := service.NewCoordinator(service.Dependencies{
		State:            store,
		GenesisPreflight: bootstrapPreflightPort{identity: identity, transport: pds, order: &order},
		Clock:            func() time.Time { return time.Unix(1_800_000_000, 0) },
	})
	require.NoError(t, err)
	return &bootstrapFixture{
		coordinator: coordinator, store: store, paths: paths, pds: pds, reader: reader,
		order: &order,
	}
}

func TestCoordinatorBootstrapRecordsLocalIdentityAndPublishesNoRecord(t *testing.T) {
	ctx := context.Background()
	fixture := newBootstrapFixture(t)
	before, err := fixture.reader.Read(ctx, publicationAuditDID)
	require.NoError(t, err)
	require.Empty(t, before.Membership())
	vault, err := service.MintVaultIdentity("coordinator bootstrap")
	require.NoError(t, err)
	layout, err := fixture.coordinator.PreflightVault(ctx, vault)
	require.NoError(t, err)
	result, err := fixture.coordinator.InitializeVault(ctx, service.BootstrapRequest{
		VaultName: "coordinator bootstrap", Vault: vault, KeyLayout: layout,
		DeviceID: bootstrapDeviceID,
	})
	require.NoError(t, err)
	assert.Equal(t, service.BootstrapLocalIdentityRecorded, result.Outcome)
	assert.Equal(t, []string{"preflight"}, *fixture.order)
	selections, err := fixture.store.VaultSelections(ctx)
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, result.Vault, selections[0].Vault)
	assert.Equal(t, bootstrapDeviceID, selections[0].DeviceID)
	assert.Equal(t, time.Unix(1_800_000_000, 0).Unix(), selections[0].RecordedAt)
	after, err := fixture.reader.Read(ctx, publicationAuditDID)
	require.NoError(t, err)
	assert.Empty(t, after.Membership())
	assert.Equal(t, before.CommitCID(), after.CommitCID())
}

func seedBootstrapRepositoryRecord(t *testing.T, pds *atprototest.MemoryPDS, collection, rkey string) {
	t.Helper()
	body := []byte(
		`{"repo":"` + publicationAuditDID + `","swapCommit":"` + pds.CurrentRevision().CommitCID.String() + `","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"` + collection + `","rkey":"` + rkey + `","value":{"$type":"` + collection + `","probe":"bootstrap"}}]}`,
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

func TestCoordinatorBootstrapSucceedsOnRepositoryHoldingOtherApplicationsRecords(t *testing.T) {
	ctx := context.Background()
	fixture := newBootstrapFixture(t)
	seedBootstrapRepositoryRecord(t, fixture.pds, "app.bsky.actor.profile", "self")
	seedBootstrapRepositoryRecord(t, fixture.pds, "com.example.thirdparty.note", "3foreignrecord")
	before, err := fixture.reader.Read(ctx, publicationAuditDID)
	require.NoError(t, err)
	require.Len(t, before.Membership(), 2)
	vault, err := service.MintVaultIdentity("used account bootstrap")
	require.NoError(t, err)
	layout, err := fixture.coordinator.PreflightVault(ctx, vault)
	require.NoError(t, err)
	result, err := fixture.coordinator.InitializeVault(ctx, service.BootstrapRequest{
		VaultName: "used account bootstrap", Vault: vault, KeyLayout: layout,
		DeviceID: bootstrapDeviceID,
	})
	require.NoError(t, err)
	assert.Equal(t, service.BootstrapLocalIdentityRecorded, result.Outcome)
	selections, err := fixture.store.VaultSelections(ctx)
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, result.Vault, selections[0].Vault)
	after, err := fixture.reader.Read(ctx, publicationAuditDID)
	require.NoError(t, err)
	assert.Contains(t, after.Membership(), atproto.RecordKey{Collection: "app.bsky.actor.profile", RKey: "self"})
	assert.Contains(
		t,
		after.Membership(),
		atproto.RecordKey{Collection: "com.example.thirdparty.note", RKey: "3foreignrecord"},
	)
	assert.Equal(t, before.CommitCID(), after.CommitCID())
}

func TestCoordinatorBootstrapPreflightRefusesAnExistingDottiePublication(t *testing.T) {
	ctx := context.Background()
	fixture := newBootstrapFixture(t)
	seedBootstrapRepositoryRecord(t, fixture.pds, "app.bsky.actor.profile", "self")
	seedBootstrapRepositoryRecord(t, fixture.pds, atproto.VaultHeadNSID, "self")
	before, err := fixture.reader.Read(ctx, publicationAuditDID)
	require.NoError(t, err)
	require.Len(t, before.Membership(), 2)
	_, err = fixture.coordinator.PreflightVault(ctx, [32]byte{0x11})
	require.ErrorIs(t, err, atproto.ErrDottiePublicationPresent)
	selections, err := fixture.store.VaultSelections(ctx)
	require.NoError(t, err)
	assert.Empty(t, selections)
	after, err := fixture.reader.Read(ctx, publicationAuditDID)
	require.NoError(t, err)
	assert.Len(t, after.Membership(), 2)
	assert.Equal(t, before.CommitCID(), after.CommitCID())
}
