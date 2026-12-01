package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/lamb-systems/dottie/internal/state"
)

type BootstrapOutcome string

const (
	BootstrapLocalIdentityRecorded BootstrapOutcome = "local-identity-recorded"
	BootstrapNotRecorded           BootstrapOutcome = "not-recorded"
)

type BootstrapRequest struct {
	VaultName string
	DeviceID  string
}

type BootstrapResult struct {
	Outcome BootstrapOutcome
	Vault   [32]byte
}

func (coordinator *Coordinator) PreflightVault(ctx context.Context) error {
	if err := coordinator.lock(ctx); err != nil {
		return err
	}
	defer coordinator.mu.Unlock()
	if coordinator.deps.GenesisPreflight == nil {
		return errors.New("genesis preflight port is unavailable")
	}
	return coordinator.deps.GenesisPreflight.Preflight(ctx)
}

func (coordinator *Coordinator) InitializeVault(
	ctx context.Context,
	request BootstrapRequest,
) (BootstrapResult, error) {
	if err := coordinator.lock(ctx); err != nil {
		return BootstrapResult{}, err
	}
	defer coordinator.mu.Unlock()
	return coordinator.initializeVaultLocked(ctx, request)
}

func (coordinator *Coordinator) initializeVaultLocked(
	ctx context.Context,
	request BootstrapRequest,
) (BootstrapResult, error) {
	if coordinator.deps.State == nil {
		return BootstrapResult{}, errors.New("bootstrap coordinator state port is unavailable")
	}
	if request.VaultName == "" {
		return BootstrapResult{}, errors.New("bootstrap vault name is required")
	}
	if request.DeviceID == "" {
		return BootstrapResult{}, errors.New("bootstrap device id is required")
	}
	vaultID, err := newLocalVaultID(request.VaultName)
	if err != nil {
		return BootstrapResult{}, err
	}
	result := BootstrapResult{Outcome: BootstrapNotRecorded, Vault: vaultID}
	if err := coordinator.deps.State.PutVaultSelection(ctx, state.VaultSelection{
		Vault: vaultID, DeviceID: request.DeviceID, RecordedAt: coordinator.deps.Clock().Unix(),
	}); err != nil {
		return result, fmt.Errorf("record the local vault selection: %w", err)
	}
	result.Outcome = BootstrapLocalIdentityRecorded
	return result, nil
}

func newLocalVaultID(vaultName string) ([32]byte, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return [32]byte{}, fmt.Errorf("mint a local vault identity: %w", err)
	}
	preimage := append([]byte("dottie/v2/vault\x00"), []byte(vaultName)...)
	preimage = append(preimage, 0)
	preimage = append(preimage, seed...)
	return sha256.Sum256(preimage), nil
}
