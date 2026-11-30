package cli

import (
	"context"
	"errors"
	"fmt"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
)

var (
	errNoAuthorizedAccount = errors.New(
		"no account is authorised locally; run dottie account login --handle HANDLE, or pass --did DID or --handle HANDLE",
	)
	errAccountDIDConfiguration = errors.New("the configured default account DID cannot be read")
	errAccountHandleResolution = errors.New("the requested account handle cannot be resolved")
)

type ambiguousAccountError struct {
	Accounts int
}

func (e *ambiguousAccountError) Error() string {
	return fmt.Sprintf(
		"%d accounts are authorised locally; --did or --handle is required to choose the account this command acts on",
		e.Accounts,
	)
}

type accountDIDSelection struct {
	DID      string
	Origin   string
	Sessions []string
}

type accountDIDSource func(context.Context, string) (accountDIDSelection, error)

const (
	accountDIDConfigured = "the configured default"
	accountDIDSession    = "the only authorised session"
)

func openAuthorizedClient(
	openKeyring accountKeyringFactory,
	env func(string) string,
) (*atproto.Client, func(), error) {
	keyring, err := openKeyring()
	if err != nil {
		return nil, nil, err
	}
	client, err := newAuthorizedAccountClient(keyring, env)
	if err != nil {
		_ = keyring.Close()
		return nil, nil, err
	}
	return client, func() { _ = keyring.Close() }, nil
}

func productionAccountDIDSource(openKeyring accountKeyringFactory, env func(string) string) accountDIDSource {
	handleFailure := func(err error) (accountDIDSelection, error) {
		return accountDIDSelection{}, fmt.Errorf("%w: %w", errAccountHandleResolution, err)
	}
	return func(ctx context.Context, handle string) (accountDIDSelection, error) {
		if handle != "" {
			client, closeClient, err := openAuthorizedClient(openKeyring, env)
			if err != nil {
				return handleFailure(err)
			}
			defer closeClient()
			identity, err := client.Discover(ctx, handle)
			if err != nil {
				return handleFailure(err)
			}
			return accountDIDSelection{DID: identity.DID}, nil
		}
		paths, err := platform.Resolve(env)
		if err != nil {
			return accountDIDSelection{}, fmt.Errorf("%w: %v", errAccountDIDConfiguration, err)
		}
		configuration, err := config.Load(paths)
		if err != nil {
			return accountDIDSelection{}, fmt.Errorf("%w: %v", errAccountDIDConfiguration, err)
		}
		if configuration.DefaultDID != "" {
			return accountDIDSelection{DID: configuration.DefaultDID, Origin: accountDIDConfigured}, nil
		}
		client, closeClient, err := openAuthorizedClient(openKeyring, env)
		if err != nil {
			return accountDIDSelection{}, err
		}
		defer closeClient()
		sessions, err := client.ListSessionDIDs(ctx)
		if err != nil {
			return accountDIDSelection{}, err
		}
		return accountDIDSelection{Sessions: sessions}, nil
	}
}

func resolveAccountDID(ctx context.Context, command *urfave.Command, source accountDIDSource) (string, error) {
	if command.String("did") != "" {
		return "", nil
	}
	selection, err := source(ctx, command.String("handle"))
	if err != nil {
		return "", err
	}
	selectDID := func(did, origin string) (string, error) {
		if err := command.Set("did", did); err != nil {
			return "", err
		}
		return origin, nil
	}
	if selection.DID != "" {
		return selectDID(selection.DID, selection.Origin)
	}
	switch len(selection.Sessions) {
	case 0:
		return "", errNoAuthorizedAccount
	case 1:
		return selectDID(selection.Sessions[0], accountDIDSession)
	}
	return "", &ambiguousAccountError{Accounts: len(selection.Sessions)}
}

func accountDIDRefusal(label string, err error) error {
	message := "the stored account sessions cannot be listed; pass --did DID"
	var ambiguous *ambiguousAccountError
	switch {
	case errors.Is(err, errNoAuthorizedAccount), errors.As(err, &ambiguous),
		errors.Is(err, errAccountDIDConfiguration):
		message = err.Error()
	case errors.Is(err, errAccountHandleResolution):
		message = accountSessionError(err) + "; pass --did DID"
	}
	return urfave.Exit(label+" refused: "+message, 3)
}

func renderResolvedAccount(did, origin string) string {
	return "account: " + escapeField(did) + " (resolved from " + origin + "; --did was omitted)\n"
}

func writeResolvedAccount(command *urfave.Command, origin string) error {
	if origin == "" {
		return nil
	}
	return writeCommandOutput(command, renderResolvedAccount(command.String("did"), origin))
}
