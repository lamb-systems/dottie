package service

import (
	"context"
	"errors"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publicationstate"
)

type FileConfigPort struct {
	Paths platform.Paths
}

func (port FileConfigPort) Load(context.Context) (config.Config, error) {
	return config.Load(port.Paths)
}

func (port FileConfigPort) Snapshot(context.Context) (config.Snapshot, error) {
	return config.OpenSnapshot(port.Paths)
}

func (port FileConfigPort) Update(
	_ context.Context,
	expected config.Token,
	mutate func(config.Config) (config.Config, error),
) (config.Snapshot, error) {
	return config.Update(port.Paths, expected, mutate)
}

func (port FileConfigPort) Acquire(
	context.Context,
) (publicationstate.LocalReviewContext, config.Token, ConfigGuard, error) {
	snapshot, guard, err := config.AcquireReader(port.Paths)
	if err != nil {
		return publicationstate.LocalReviewContext{}, config.Token{}, nil, err
	}
	review := publicationstate.LocalReviewContext{
		SelectionDigest: snapshot.Selection.Digest, SelectionRevision: snapshot.Selection.Revision,
		ApprovalDigest: snapshot.Approval.Digest, ApprovalRevision: snapshot.Approval.Revision,
	}
	return review, snapshot.Token, guard, nil
}

func (coordinator *Coordinator) UpdateConfig(
	ctx context.Context,
	update func(config.Config) (config.Config, error),
) (config.Config, error) {
	if update == nil || coordinator.deps.Config == nil {
		return config.Config{}, errors.New("coordinator config update is unavailable")
	}
	if err := coordinator.lock(ctx); err != nil {
		return config.Config{}, err
	}
	defer coordinator.mu.Unlock()
	snapshot, err := coordinator.deps.Config.Snapshot(ctx)
	if err != nil {
		return config.Config{}, err
	}
	updated, err := coordinator.deps.Config.Update(ctx, snapshot.Token, update)
	if err != nil {
		return config.Config{}, err
	}
	return updated.Config, nil
}
