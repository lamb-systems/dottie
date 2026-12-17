package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	urfave "github.com/urfave/cli/v3"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
)

func TestPullConfirmationTokenBindsTheVaultThePlanTheStateAndTheObservation(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	plan := sha256.Sum256([]byte("prepared plan"))
	state := sha256.Sum256([]byte("staged state"))
	observation := sha256.Sum256([]byte("observed position"))
	token := pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{})
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding,
			sha256.Sum256([]byte("changed plan")),
			state,
			observation,
			pullApplyTargetBinding{},
		),
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding,
			plan,
			sha256.Sum256([]byte("moved state")),
			observation,
			pullApplyTargetBinding{},
		),
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding,
			plan,
			state,
			sha256.Sum256([]byte("moved observation")),
			pullApplyTargetBinding{},
		),
	)
	otherVault := binding
	otherVault.Vault = [32]byte{0x63}
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(otherVault, plan, state, observation, pullApplyTargetBinding{}),
	)
	otherAccount := binding
	otherAccount.AccountDID = "did:plc:zyxwvutsrqponmlkjihgfedc"
	otherAccount.Repository = "at://" + otherAccount.AccountDID
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(otherAccount, plan, state, observation, pullApplyTargetBinding{}),
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding, plan, state, observation, pullApplyTargetBinding{Configuration: config.Token{0x21}},
		),
		"the token does not bind the configuration it was reviewed against",
	)
	assert.NotEqual(
		t,
		token,
		pullApplyConfirmationToken(
			binding, plan, state, observation, pullApplyTargetBinding{SelectionRevision: 2},
		),
		"the token does not bind the selection revision",
	)
	assert.Equal(t, token, pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{}))
}

func TestPullConfirmationTokenBindsTheKeyLayout(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	plan := sha256.Sum256([]byte("prepared plan"))
	state := sha256.Sum256([]byte("staged state"))
	observation := sha256.Sum256([]byte("observed position"))
	original := pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{})
	extraBinding := binding
	extraBinding.KeyLayout = publication.KeyLayoutExtra
	extra := pullApplyConfirmationToken(extraBinding, plan, state, observation, pullApplyTargetBinding{})
	assert.NotEqual(t, original, extra, "the confirmation token does not bind the key layout")
	assert.Equal(t, original, pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{}))
}

func TestPullAcceptPositionTokenBindsTheBindingTheFloorAndTheObservedPosition(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	recordCID := []byte{0x01, 0x02, 0x03}
	observation := sha256.Sum256([]byte("observed position"))
	token := pullAcceptPositionConfirmationToken(binding, 3, true, recordCID, 7, observation, pullApplyTargetBinding{})
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 4, true, recordCID, 7, observation, pullApplyTargetBinding{}),
		"the token does not bind the floor revision",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 3, false, recordCID, 7, observation, pullApplyTargetBinding{}),
		"the token does not bind first use versus advance",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(
			binding,
			3,
			true,
			[]byte{0x01, 0x02, 0x04},
			7,
			observation,
			pullApplyTargetBinding{},
		),
		"the token does not bind the observed record",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 3, true, recordCID, 8, observation, pullApplyTargetBinding{}),
		"the token does not bind the observed sequence",
	)
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(
			binding,
			3,
			true,
			recordCID,
			7,
			sha256.Sum256([]byte("moved observation")),
			pullApplyTargetBinding{},
		),
		"the token does not bind the observation digest",
	)
	otherVault := binding
	otherVault.Vault = [32]byte{0x63}
	assert.NotEqual(
		t,
		token,
		pullAcceptPositionConfirmationToken(otherVault, 3, true, recordCID, 7, observation, pullApplyTargetBinding{}),
		"the token does not bind the vault",
	)
	assert.Equal(
		t,
		token,
		pullAcceptPositionConfirmationToken(binding, 3, true, recordCID, 7, observation, pullApplyTargetBinding{}),
	)
}

type pullTestStageRefusalError struct {
	stage  string
	reason string
}

func (refusal pullTestStageRefusalError) Error() string  { return "synthetic accept refusal" }
func (refusal pullTestStageRefusalError) Stage() string  { return refusal.stage }
func (refusal pullTestStageRefusalError) Reason() string { return refusal.reason }

func TestPullRendersAnAcceptRefusalAsAppliedButNotAccepted(t *testing.T) {
	fixture := newPullTestFixture(t)
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, &pullTestReader{}, nil)
	report := "pull: applied changes=1 unchanged=0 bytes=19\n"
	refused := pullAcceptFailure(
		command,
		"pull",
		report,
		pullTestStageRefusalError{stage: "accept-material", reason: "stale"},
	)
	var exitError urfave.ExitCoder
	require.ErrorAs(t, refused, &exitError)
	assert.Equal(t, 3, exitError.ExitCode())
	assert.Equal(t, report+"pull: applied but not accepted (accept-material/stale)\n", stdout.String())
	assert.Contains(t, exitError.Error(), "the accepted floor is unchanged")

	stdout.Reset()
	unconfirmed := pullAcceptFailure(command, "pull", report, context.Canceled)
	require.ErrorAs(t, unconfirmed, &exitError)
	assert.Equal(t, 4, exitError.ExitCode())
	assert.Equal(t, report+"pull: applied but not accepted (accept)\n", stdout.String())
	assert.Contains(t, exitError.Error(), "not confirmed")
}

func TestPullRefusesAStagingRefusalBeforeApplyingAnything(t *testing.T) {
	moved := pullAcceptStagingFailure(
		"pull",
		pullTestStageRefusalError{stage: "accept-position", reason: "revision_moved"},
	)
	var exitError urfave.ExitCoder
	require.ErrorAs(t, moved, &exitError)
	assert.Equal(t, 3, exitError.ExitCode())
	assert.Contains(t, moved.Error(), "the accepted floor changed after the apply plan was prepared")

	refused := pullAcceptStagingFailure(
		"pull",
		pullTestStageRefusalError{stage: "accept-prepare", reason: "proposal_refused"},
	)
	require.ErrorAs(t, refused, &exitError)
	assert.Equal(t, 3, exitError.ExitCode())
	assert.Contains(t, refused.Error(), "accept-prepare/proposal_refused")
	assert.Contains(t, refused.Error(), "nothing was changed")
}

func TestPullApplyConfirmationBindsTheFileSetTargetRootAndConfigurationRevisions(t *testing.T) {
	binding := pullTestFileSetBinding()
	plan := sha256.Sum256([]byte("file-set plan"))
	state := sha256.Sum256([]byte("file-set state"))
	observation := sha256.Sum256([]byte("file-set observation"))
	target := pullApplyTargetBinding{
		TargetID:          "files",
		Root:              model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		SelectionRevision: 2, ApprovalRevision: 3,
	}
	token := pullApplyConfirmationToken(binding, plan, state, observation, target)
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{}))
	changedTarget := target
	changedTarget.TargetID = "other"
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedTarget))
	changedRoot := target
	changedRoot.Root.Path = "other"
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedRoot))
	changedSelection := target
	changedSelection.SelectionRevision++
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedSelection))
	changedApproval := target
	changedApproval.ApprovalRevision++
	assert.NotEqual(t, token, pullApplyConfirmationToken(binding, plan, state, observation, changedApproval))
	assert.Equal(t, token, pullApplyConfirmationToken(binding, plan, state, observation, target))
}

func TestPullAdoptionTokenBindsTheRecordTheFloorAndTheAdoptedTarget(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Vault:      [32]byte{0x62},
	}
	binding.Repository = "at://" + pullTestDID
	recordCID := []byte{0x01, 0x02, 0x03}
	adoption := &pullApplyTargetAdoption{
		ConfigToken: config.Token{0x11},
		Targets: []config.Target{{
			ID: "files", Source: model.SourceFiles, Mode: config.Review,
			Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
	}
	token := pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, adoption)
	assert.Equal(t, token, pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, adoption))

	otherFloor := pullAdoptionConfirmationToken(binding, 4, true, recordCID, 7, adoption)
	assert.NotEqual(t, token, otherFloor, "the token does not bind the floor revision")
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, false, recordCID, 7, adoption),
		"the token does not bind first use versus advance",
	)
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, []byte{0x01, 0x02, 0x04}, 7, adoption),
		"the token does not bind the observed record",
	)
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 8, adoption),
		"the token does not bind the observed sequence",
	)
	otherVault := binding
	otherVault.Vault = [32]byte{0x63}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(otherVault, 3, true, recordCID, 7, adoption),
		"the token does not bind the vault",
	)

	movedConfig := &pullApplyTargetAdoption{ConfigToken: config.Token{0x12}, Targets: adoption.Targets}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, movedConfig),
		"the token does not bind the configuration it was reviewed against",
	)
	movedRoot := &pullApplyTargetAdoption{
		ConfigToken: adoption.ConfigToken,
		Targets: []config.Target{{
			ID: "files", Source: model.SourceFiles, Mode: config.Review,
			Root: &config.Root{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
		}},
	}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, movedRoot),
		"the token does not bind the adopted root",
	)
	movedID := &pullApplyTargetAdoption{
		ConfigToken: adoption.ConfigToken,
		Targets: []config.Target{{
			ID: "other", Source: model.SourceFiles, Mode: config.Review,
			Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
		}},
	}
	assert.NotEqual(
		t,
		token,
		pullAdoptionConfirmationToken(binding, 3, true, recordCID, 7, movedID),
		"the token does not bind the adopted identifier",
	)
}

func TestOriginalLayoutPullTokensRemainByteIdentical(t *testing.T) {
	binding := publicationstate.Binding{
		AccountDID: pullTestDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + pullTestDID,
		Vault:      [32]byte{0x62},
	}
	plan := sha256.Sum256([]byte("prepared plan"))
	state := sha256.Sum256([]byte("staged state"))
	observation := sha256.Sum256([]byte("observed position"))
	assert.Equal(t,
		"3b3cca1b3ffab54648cc47f4667f6bc5d16411af1eecdf41a7790ecb341459ba",
		fmt.Sprintf("%x", pullApplyConfirmationToken(binding, plan, state, observation, pullApplyTargetBinding{})),
	)
	assert.Equal(
		t,
		"7ecb511ca29f9e3fe8c9392ce9768797b18d98aa9b0f4d73a63842386e597337",
		fmt.Sprintf(
			"%x",
			pullAcceptPositionConfirmationToken(
				binding,
				3,
				true,
				[]byte{1, 2, 3},
				7,
				observation,
				pullApplyTargetBinding{},
			),
		),
	)
	assert.Equal(
		t,
		"ab49cff2ebf8d49a4ef482b847de5c79cc25e90b8822b0d0f705fad11726d2dd",
		fmt.Sprintf(
			"%x",
			pullAdoptionConfirmationToken(binding, 3, true, []byte{1, 2, 3}, 7, &pullApplyTargetAdoption{}),
		),
	)
	extra := binding
	extra.KeyLayout = publication.KeyLayoutExtra
	assert.NotEqual(
		t,
		pullAcceptPositionConfirmationToken(
			binding,
			3,
			true,
			[]byte{1, 2, 3},
			7,
			observation,
			pullApplyTargetBinding{},
		),
		pullAcceptPositionConfirmationToken(extra, 3, true, []byte{1, 2, 3}, 7, observation, pullApplyTargetBinding{}),
	)
	assert.NotEqual(t,
		pullAdoptionConfirmationToken(binding, 3, true, []byte{1, 2, 3}, 7, &pullApplyTargetAdoption{}),
		pullAdoptionConfirmationToken(extra, 3, true, []byte{1, 2, 3}, 7, &pullApplyTargetAdoption{}),
	)
}
