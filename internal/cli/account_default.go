package cli

import (
	"context"
	"errors"

	urfave "github.com/urfave/cli/v3"

	"github.com/bluesky-social/indigo/atproto/syntax"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/platform"
)

func newAccountDefaultCommand(
	openKeyring accountKeyringFactory,
	options accountSessionOptions,
) *urfave.Command {
	return &urfave.Command{
		Name:  "default",
		Usage: "set, show or clear the account DID used when neither --did nor --handle is given",
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "did", Usage: "account DID to select by default", OnlyOnce: true},
			&urfave.StringFlag{
				Name:     "handle",
				Usage:    "account handle to resolve and select by default",
				OnlyOnce: true,
			},
			&urfave.BoolFlag{Name: "clear", Usage: "remove the configured default account DID", OnlyOnce: true},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("account default accepts no positional arguments")
			}
			if command.Bool("clear") && (command.IsSet("did") || command.IsSet("handle")) {
				return usageExit("account default accepts --did, --handle or --clear, not more than one")
			}
			if command.Bool("clear") {
				return setAndRenderDefaultAccountDID(command, options.env, "")
			}
			if command.IsSet("did") && command.IsSet("handle") {
				return usageExit("account default accepts --did or --handle, not both")
			}
			if command.IsSet("did") {
				did := command.String("did")
				if did == "" {
					return usageExit("missing value for --did")
				}
				if _, err := syntax.ParseDID(did); err != nil {
					return usageExit("--did must be a valid account DID")
				}
				return setAndRenderDefaultAccountDID(command, options.env, did)
			}
			if command.IsSet("handle") {
				handle := command.String("handle")
				if handle == "" {
					return usageExit("missing value for --handle")
				}
				if _, err := syntax.ParseHandle(handle); err != nil {
					return usageExit("--handle must be a valid account handle")
				}
				did, _, err := accountTarget(ctx, command, openKeyring, options)
				if err != nil {
					return accountCommandFailure(err)
				}
				return setAndRenderDefaultAccountDID(command, options.env, did)
			}
			current, err := loadDefaultAccountDID(options.env)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, renderDefaultAccountDID(current))
		},
	}
}

func setAndRenderDefaultAccountDID(command *urfave.Command, env func(string) string, did string) error {
	if err := setDefaultAccountDID(env, did); err != nil {
		return err
	}
	return writeCommandOutput(command, renderDefaultAccountDID(did))
}

func renderDefaultAccountDID(did string) string {
	if did == "" {
		return "default account DID: none\n"
	}
	return "default account DID: " + escapeField(did) + "\n"
}

func loadDefaultAccountDID(env func(string) string) (string, error) {
	paths, err := platform.Resolve(env)
	if err != nil {
		return "", err
	}
	current, err := config.Load(paths)
	if err != nil {
		return "", err
	}
	return current.DefaultDID, nil
}

func setDefaultAccountDID(env func(string) string, did string) error {
	paths, err := platform.Resolve(env)
	if err != nil {
		return err
	}
	for range configUpdateAttempts {
		snapshot, err := config.OpenSnapshot(paths)
		if err != nil {
			return err
		}
		if snapshot.Config.DefaultDID == did {
			return nil
		}
		_, err = config.Update(paths, snapshot.Token, func(current config.Config) (config.Config, error) {
			current.DefaultDID = did
			return current, nil
		})
		if err == nil {
			return nil
		}
		if !errors.Is(err, config.ErrConfigStale) {
			return err
		}
	}
	return errors.New("configuration changed while the default account DID was being stored; retry")
}
