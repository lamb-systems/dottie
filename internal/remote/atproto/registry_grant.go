package atproto

import "context"

type registryGrantRequirementKey struct{}

func RequireRegistryGrant(ctx context.Context) context.Context {
	return context.WithValue(ctx, registryGrantRequirementKey{}, true)
}

func requireRegistryGrant(ctx context.Context, session *Session) error {
	if ctx == nil || ctx.Value(registryGrantRequirementKey{}) == nil {
		return nil
	}
	if session == nil || !HasRegistryScope(session.Scopes) {
		return ErrDottieRegistryGrantRequired
	}
	return nil
}
