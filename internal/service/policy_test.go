package service

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

type policySettings struct{}

func (policySettings) Resolve(_ context.Context, _, schemaID, _ string) (string, error) {
	if schemaID == "org.gnome.desktop.interface" {
		return "/org/gnome/desktop/interface/", nil
	}
	return "/org/gnome/desktop/calendar/", nil
}

func (policySettings) Capture(context.Context, string, []SettingRef) (SettingsCapture, error) {
	return SettingsCapture{}, nil
}

func (policySettings) Backend() syncengine.SettingsBackend { return nil }

func approvedGNOMETarget(t *testing.T) config.Target {
	t.Helper()
	categories := []string{"appearance"}
	keys, err := matrix.SelectCategories(categories)
	require.NoError(t, err)
	digest, err := matrix.KeySetDigest(keys)
	require.NoError(t, err)
	return config.Target{ID: "desktop", Source: model.SourceGNOME, GNOMEPolicy: &config.GNOMEPolicy{
		Approval:      config.GNOMEApprovalApproved,
		Categories:    categories,
		MatrixVersion: matrix.Version,
		KeyDigest:     hex.EncodeToString(digest[:]),
	}}
}

func TestApprovedSettingsRefusesPendingMatrixDriftAndDigestDrift(t *testing.T) {
	target := approvedGNOMETarget(t)
	refs, err := approvedSettings(context.Background(), policySettings{}, target)
	require.NoError(t, err)
	assert.NotEmpty(t, refs)
	assert.Equal(t, "/org/gnome/desktop/interface/", refs[0].Path)

	pending := target
	pending.GNOMEPolicy = &config.GNOMEPolicy{Approval: config.GNOMEApprovalPending}
	_, err = approvedSettings(context.Background(), policySettings{}, pending)
	require.ErrorIs(t, err, ErrGNOMEReapproval)

	matrixDrift := target
	policyCopy := *target.GNOMEPolicy
	policyCopy.MatrixVersion++
	matrixDrift.GNOMEPolicy = &policyCopy
	_, err = approvedSettings(context.Background(), policySettings{}, matrixDrift)
	require.ErrorIs(t, err, ErrGNOMEReapproval)

	digestDrift := target
	policyCopy = *target.GNOMEPolicy
	policyCopy.KeyDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	digestDrift.GNOMEPolicy = &policyCopy
	_, err = approvedSettings(context.Background(), policySettings{}, digestDrift)
	assert.ErrorIs(t, err, ErrGNOMEReapproval)
}
