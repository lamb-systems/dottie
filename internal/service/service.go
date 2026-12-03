package service

import (
	"context"
	"errors"
	"time"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/source/files"
	"github.com/lamb-systems/dottie/internal/state"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

var (
	ErrNoVaultSelection        = errors.New("no local vault selection")
	ErrAmbiguousVaultSelection = errors.New("multiple local vault selections require an explicit vault")
	ErrGNOMEReapproval         = errors.New("GNOME category approval requires re-approval")
	ErrUnapprovedEntry         = errors.New("remote or base entry is not approved by local target policy")
	ErrRevokeApprovalMismatch  = errors.New(
		"revocation approval fingerprint does not match the current verified device",
	)
)

type ConfigPort interface {
	Load(context.Context) (config.Config, error)
	Snapshot(context.Context) (config.Snapshot, error)
	Update(context.Context, config.Token, func(config.Config) (config.Config, error)) (config.Snapshot, error)
}

type ConfigGuard interface {
	Release()
}

type ReviewSource interface {
	Acquire(context.Context) (publicationstate.LocalReviewContext, config.Token, ConfigGuard, error)
}

type CapturePort interface {
	Capture(context.Context, config.Target, string) (files.Result, error)
}

type SettingsPort interface {
	Resolve(context.Context, string, string, string) (string, error)
	Capture(context.Context, string, []SettingRef) (SettingsCapture, error)
	Backend() syncengine.SettingsBackend
}

type GenesisPreflightPort interface {
	Preflight(context.Context, [32]byte) (publication.KeyLayout, error)
}

type VaultSelection struct {
	Vault      [32]byte
	DeviceID   string
	Alias      string
	AccountDID string
	Backend    string
	Layout     string
}

type SettingRef struct {
	SchemaID string
	Path     string
	Key      string
}

type SettingsCapture struct {
	Entries []model.Entry
	Unknown []model.EntryKey
}

type Dependencies struct {
	Config           ConfigPort
	State            *state.Store
	Files            CapturePort
	Settings         SettingsPort
	GenesisPreflight GenesisPreflightPort
	Clock            func() time.Time
	Filesystem       files.ApplyFileSystem
	Paths            platform.Paths
}

type StatusState string

const (
	StatusCaptured            StatusState = "captured"
	StatusPending             StatusState = "pending"
	StatusCommitted           StatusState = "committed"
	StatusDownloaded          StatusState = "downloaded"
	StatusApplied             StatusState = "applied"
	StatusSkipped             StatusState = "skipped"
	StatusConflicted          StatusState = "conflicted"
	StatusUnknown             StatusState = "unknown"
	StatusLocked              StatusState = "locked"
	StatusAuthExpired         StatusState = "auth-expired"
	StatusFreshnessUnverified StatusState = "freshness-unverified"
	StatusBaseRecordingFailed StatusState = "base-recording-failed"
	StatusNoOp                StatusState = "no-op"
	StatusQueued              StatusState = "queued"
	StatusStarved             StatusState = "starved"
	StatusFenceLost           StatusState = "fence-lost"
	StatusSuperseded          StatusState = "superseded"
	StatusUnavailable         StatusState = "unavailable"
	StatusRejected            StatusState = "rejected"
)

type Status struct {
	Vaults         []VaultSelection
	AdoptedVault   [32]byte
	AdoptedBackend string
	AdoptedLayout  string
	Targets        []TargetStatus
}

type TargetStatus struct {
	ID     string
	Source string
	Mode   config.Mode
	State  StatusState
	Reason string
	Items  int
}
