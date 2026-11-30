package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/preset"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/state"
)

func runTargets(args []string, stdout, stderr io.Writer, env func(string) string) int {
	exitCode := 0
	root := newTargetsCommand(stdout, stderr, env, &exitCode)
	arguments := append([]string{"targets"}, args...)
	ctx := context.Background()
	if err := root.Run(ctx, arguments); err != nil && exitCode == 0 {
		root.ExitErrHandler(ctx, root, err)
	}
	return exitCode
}

func newTargetsCommand(stdout, stderr io.Writer, env func(string) string, exitCode *int) *urfave.Command {
	usageHandler := func(_ context.Context, _ *urfave.Command, err error, _ bool) error {
		return urfave.Exit("usage: "+escapeField(err.Error()), 2)
	}
	commandOptions := func(command *urfave.Command) *urfave.Command {
		command.Suggest = false
		command.DefaultCommand = ""
		command.UseShortOptionHandling = false
		command.EnableShellCompletion = false
		command.ReadArgsFromStdin = false
		command.OnUsageError = usageHandler
		return command
	}

	idFlag := &urfave.StringFlag{Name: "id", Usage: "target identifier", OnlyOnce: true}
	modeFlag := &urfave.StringFlag{Name: "mode", Usage: "target consent mode", OnlyOnce: true}
	excludeFlag := &urfave.StringSliceFlag{Name: "exclude", Usage: "file exclusion pattern"}
	categoryFlag := &urfave.StringSliceFlag{Name: "category", Usage: "GNOME category identifier"}
	sourceFlag := &urfave.StringFlag{Name: "source", Usage: "target source: files or gnome", OnlyOnce: true}
	presetFlag := &urfave.StringFlag{Name: "preset", Usage: "preset identifier", OnlyOnce: true}
	addCategoryFlag := &urfave.StringSliceFlag{Name: "category", Usage: "GNOME category identifier"}

	list := commandOptions(&urfave.Command{
		Name: "list",
		Action: func(_ context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("targets list takes no arguments")
			}
			_, current, err := loadTargetsConfig(env)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, listTargets(current))
		},
	})

	add := commandOptions(&urfave.Command{
		Name: "add",
		Flags: []urfave.Flag{
			idFlag, modeFlag, excludeFlag, sourceFlag, presetFlag, addCategoryFlag,
		},
		DisableSliceFlagSeparator: true,
		Action: func(ctx context.Context, command *urfave.Command) error {
			options := addOptions{
				id:         command.String("id"),
				idSet:      command.IsSet("id"),
				mode:       config.Mode(command.String("mode")),
				modeSet:    command.IsSet("mode"),
				excludes:   command.StringSlice("exclude"),
				source:     command.String("source"),
				sourceSet:  command.IsSet("source"),
				preset:     command.String("preset"),
				presetSet:  command.IsSet("preset"),
				categories: command.StringSlice("category"),
			}
			if err := validateAddOptions(command, options, command.Args().Slice()); err != nil {
				return err
			}
			selection, err := resolveAddSelection(options, command.Args().Slice())
			if err != nil {
				return err
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(paths platform.Paths, current config.Config) (config.Config, string, error) {
					return addTarget(options, selection, paths, current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	remove := commandOptions(&urfave.Command{
		Name: "remove",
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 1 || command.Args().First() == "" {
				return usageExit("usage: dottie targets remove <id>")
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(_ platform.Paths, current config.Config) (config.Config, string, error) {
					return removeTarget(command.Args().First(), current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	mode := commandOptions(&urfave.Command{
		Name: "mode",
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 2 || command.Args().First() == "" || command.Args().Get(1) == "" {
				return usageExit("usage: dottie targets mode <id> <auto-apply|review|backup-only>")
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(_ platform.Paths, current config.Config) (config.Config, string, error) {
					return setTargetMode(command.Args().First(), config.Mode(command.Args().Get(1)), current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	approve := commandOptions(&urfave.Command{
		Name:                      "approve",
		Flags:                     []urfave.Flag{idFlag, presetFlag, categoryFlag},
		DisableSliceFlagSeparator: true,
		Action: func(ctx context.Context, command *urfave.Command) error {
			id := command.String("id")
			values := []flagValue{
				{name: "id", value: id},
				{name: "preset", value: command.String("preset")},
			}
			for _, category := range command.StringSlice("category") {
				values = append(values, flagValue{name: "category", value: category})
			}
			if err := rejectFlagValues(command, values); err != nil {
				return err
			}
			if command.NArg() != 0 {
				return usageExit("targets approve takes no positional arguments")
			}
			if !command.IsSet("id") || id == "" {
				return usageExit("targets approve requires --id")
			}
			categories, err := approveCategories(command)
			if err != nil {
				return err
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(_ platform.Paths, current config.Config) (config.Config, string, error) {
					return approveGNOMETarget(id, categories, current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	categories := commandOptions(&urfave.Command{
		Name: "categories",
		Action: func(_ context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("targets categories takes no arguments")
			}
			output, err := listGNOMECategories()
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	root := commandOptions(&urfave.Command{
		Name:     "targets",
		Commands: []*urfave.Command{list, add, remove, mode, approve, categories},
		Action: func(_ context.Context, _ *urfave.Command) error {
			return usageExit("expected list, add, remove, mode, approve or categories")
		},
		Writer:    stdout,
		ErrWriter: stderr,
	})
	root.Writer = stdout
	root.ErrWriter = stderr
	root.ExitErrHandler = func(_ context.Context, command *urfave.Command, err error) {
		code := 1
		if exitError, ok := errors.AsType[urfave.ExitCoder](err); ok {
			code = exitError.ExitCode()
		}
		if code >= 3 {
			code = 2
		}
		if code != 1 && code != 2 {
			code = 1
		}
		if message := escapeErrorMessage(err.Error()); message != "" {
			fmt.Fprintf(command.ErrWriter, "dottie: %s\n", message)
		}
		*exitCode = code
	}
	return root
}

func usageExit(message string) error {
	return urfave.Exit("usage: "+message, 2)
}

func writeCommandOutput(command *urfave.Command, output string) error {
	if _, err := io.WriteString(command.Root().Writer, output); err != nil {
		return urfave.Exit("cannot write command output", 1)
	}
	return nil
}

func loadTargetsConfig(env func(string) string) (platform.Paths, config.Config, error) {
	paths, err := platform.Resolve(env)
	if err != nil {
		return platform.Paths{}, config.Config{}, urfave.Exit(err.Error(), 1)
	}
	current, err := config.Load(paths)
	if err != nil {
		return platform.Paths{}, config.Config{}, urfave.Exit(err.Error(), 1)
	}
	return paths, current, nil
}

func listTargets(current config.Config) string {
	if len(current.Targets) == 0 {
		return "no targets selected\n"
	}
	var output strings.Builder
	for _, target := range current.Targets {
		selector := "gnome"
		count := 0
		if target.Source == model.SourceFiles && target.Root != nil {
			selector = "files:" + string(target.Root.Base)
			if target.Root.Path != "." {
				selector += "/" + target.Root.Path
			}
			count = len(target.Root.Exclude)
		}
		fmt.Fprintf(
			&output,
			"%s\t%s\t%s\texcludes=%d\n",
			escapeField(target.ID),
			escapeField(string(target.ModeOrDefault(current.Defaults))),
			escapeField(selector),
			count,
		)
	}
	return output.String()
}

func filesPresetRoot(p *preset.Preset) (preset.Root, error) {
	if p == nil {
		return preset.Root{}, urfave.Exit("files preset is required", 1)
	}
	if len(p.Roots) == 0 {
		return preset.Root{}, urfave.Exit("preset "+escapeField(p.ID)+" declares no roots", 1)
	}
	if len(p.Roots) != 1 {
		return preset.Root{}, urfave.Exit(
			fmt.Sprintf(
				"preset %s declares %d roots; multi-root files presets are not supported",
				escapeField(p.ID),
				len(p.Roots),
			),
			1,
		)
	}
	return p.Roots[0], nil
}

func addTarget(
	options addOptions,
	selection addSelection,
	paths platform.Paths,
	current config.Config,
) (config.Config, string, error) {
	if selection.source == sourceGNOME {
		return addSettingsTarget(options, selection, paths, current)
	}
	return addFilesTarget(options, selection, paths, current)
}

func addFilesTarget(
	options addOptions,
	selection addSelection,
	paths platform.Paths,
	current config.Config,
) (config.Config, string, error) {
	var root config.Root
	requestedID := options.id
	requestedExcludes := len(options.excludes) > 0
	if selection.preset != nil {
		declared := selection.preset.Roots[0]
		absolute := filepath.Join(rootBasePath(paths, declared.Base), filepath.FromSlash(declared.Path))
		resolved, err := config.ResolveSelectionForAdoption(paths, absolute, declared.Kind)
		if err != nil {
			return current, "", urfave.Exit(err.Error(), 1)
		}
		if resolved.Base != declared.Base || resolved.Path != declared.Path || resolved.Kind != declared.Kind {
			return current, "", urfave.Exit(
				"preset "+escapeField(selection.preset.ID)+" root resolves to files:"+
					escapeField(string(resolved.Base)+"/"+resolved.Path)+" here and cannot be added as files:"+
					escapeField(string(declared.Base)+"/"+declared.Path),
				1,
			)
		}
		root = resolved
		root.Exclude = uniqueStrings(
			append(append([]string(nil), declared.Exclude...), options.excludes...),
		)
		requestedExcludes = true
		if !options.idSet {
			requestedID = selection.preset.ID
		}
	} else {
		resolved, err := config.ResolveSelection(paths, selection.path)
		if err != nil {
			return current, "", urfave.Exit(err.Error(), 1)
		}
		root = resolved
		root.Exclude = uniqueStrings(append([]string(nil), options.excludes...))
	}
	id := requestedID
	if id == "" {
		id = config.DeriveID(root.Base, root.Path)
	}
	target := config.Target{ID: id, Source: model.SourceFiles, Root: &root}
	if options.modeSet {
		target.Mode = options.mode
	}
	if err := (config.Config{Version: config.Version, Targets: []config.Target{target}}).Validate(); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	for _, existing := range current.Targets {
		if !sameRoot(existing.Root, target.Root) {
			continue
		}
		if (requestedID != "" && requestedID != existing.ID) || (options.modeSet && options.mode != existing.Mode) ||
			(requestedExcludes && !sameStringSet(root.Exclude, existingExcludes(existing.Root))) {
			return current, "", urfave.Exit(
				fmt.Sprintf(
					"selection already belongs to %s; use 'targets mode' or 'targets remove' to change it",
					escapeField(existing.ID),
				),
				1,
			)
		}
		return current, "already selected " + escapeField(existing.ID) + "\n", nil
	}
	if err := config.CheckAddition(current, paths, target); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	current.Targets = append(current.Targets, target)
	selector := "files:" + string(root.Base) + "/" + root.Path
	mode := target.ModeOrDefault(current.Defaults)
	return current, fmt.Sprintf(
		"added %s (%s, mode %s)\n",
		escapeField(id),
		escapeField(selector),
		escapeField(string(mode)),
	), nil
}

func addSettingsTarget(
	options addOptions,
	selection addSelection,
	paths platform.Paths,
	current config.Config,
) (config.Config, string, error) {
	policy, err := config.ApprovedGNOMEPolicy(selection.categories)
	if err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	if existing, found := current.Target(options.id); found {
		if existing.Source != model.SourceGNOME {
			return current, "", urfave.Exit(
				"target "+escapeField(options.id)+" is already a "+escapeField(string(existing.Source))+
					" target; remove it first",
				1,
			)
		}
		if options.modeSet && options.mode != existing.ModeOrDefault(current.Defaults) {
			return current, "", urfave.Exit(
				"target "+escapeField(options.id)+" is already configured with mode "+
					escapeField(string(existing.ModeOrDefault(current.Defaults)))+"; use 'targets mode' to change it",
				1,
			)
		}
		if sameGNOMEPolicy(existing.GNOMEPolicy, policy) {
			return current, "already approved " + escapeField(options.id) + " (" +
				gnomePolicySummary(policy) + ")\n", nil
		}
		return current, "", urfave.Exit(
			"target "+escapeField(options.id)+" already exists; use 'targets approve' to change its categories",
			1,
		)
	}
	target := config.Target{ID: options.id, Source: model.SourceGNOME, GNOMEPolicy: &policy}
	if options.modeSet {
		target.Mode = options.mode
	}
	if err := (config.Config{Version: config.Version, Targets: []config.Target{target}}).Validate(); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	if err := config.CheckAddition(current, paths, target); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	current.Targets = append(current.Targets, target)
	mode := target.ModeOrDefault(current.Defaults)
	return current, fmt.Sprintf(
		"added %s (gnome, %s, mode %s)\n",
		escapeField(options.id),
		gnomePolicySummary(policy),
		escapeField(string(mode)),
	), nil
}

func gnomePolicySummary(policy config.GNOMEPolicy) string {
	return fmt.Sprintf(
		"categories=%s, matrix=%d, digest=%s",
		escapeField(strings.Join(policy.Categories, ",")),
		policy.MatrixVersion,
		escapeField(policy.KeyDigest),
	)
}

type modeError struct{ value string }

func (e modeError) Error() string {
	return "invalid mode \"" + escapeField(e.value) + "\""
}

type addOptions struct {
	id         string
	idSet      bool
	mode       config.Mode
	modeSet    bool
	excludes   []string
	source     string
	sourceSet  bool
	preset     string
	presetSet  bool
	categories []string
}

const (
	sourceFiles = "files"
	sourceGNOME = "gnome"
)

type addSelection struct {
	source     string
	path       string
	preset     *preset.Preset
	categories []string
}

func validateAddOptions(command *urfave.Command, options addOptions, arguments []string) error {
	if err := rejectFlagValues(command, options.flagValues()); err != nil {
		return err
	}
	if options.presetSet && len(options.categories) != 0 {
		return usageExit("targets add takes --preset or --category, not both")
	}
	if options.presetSet && len(arguments) != 0 {
		return usageExit("targets add takes a selection path or --preset, not both")
	}
	if options.idSet && options.id == "" {
		return usageExit("missing value for --id")
	}
	if options.modeSet && options.mode == "" {
		return usageExit("missing value for --mode")
	}
	if slices.Contains(options.excludes, "") {
		return usageExit("missing value for --exclude")
	}
	if options.modeSet && !validMode(options.mode) {
		return urfave.Exit(modeError{value: string(options.mode)}.Error(), 1)
	}
	if options.sourceSet && options.source == "" {
		return usageExit("missing value for --source")
	}
	if options.sourceSet && options.source != sourceFiles && options.source != sourceGNOME {
		return usageExit("unknown source " + escapeField(options.source) + "; use files or gnome")
	}
	if options.presetSet && options.preset == "" {
		return usageExit("missing value for --preset")
	}
	if slices.Contains(options.categories, "") {
		return usageExit("missing value for --category")
	}
	return nil
}

func rejectFlagValues(command *urfave.Command, values []flagValue) error {
	for _, candidate := range values {
		if swallowsFlag(command, candidate.value) {
			return usageExit("--" + candidate.name + " must not take another flag as its value; write --" +
				candidate.name + "=VALUE")
		}
	}
	return nil
}

func swallowsFlag(command *urfave.Command, value string) bool {
	name, found := strings.CutPrefix(value, "--")
	if !found || name == "" {
		return false
	}
	for _, flag := range command.Flags {
		if slices.Contains(flag.Names(), name) {
			return true
		}
	}
	return false
}

type flagValue struct {
	name  string
	value string
}

func (options addOptions) flagValues() []flagValue {
	values := []flagValue{
		{name: "id", value: options.id},
		{name: "mode", value: string(options.mode)},
		{name: "source", value: options.source},
		{name: "preset", value: options.preset},
	}
	for _, category := range options.categories {
		values = append(values, flagValue{name: "category", value: category})
	}
	for _, exclude := range options.excludes {
		values = append(values, flagValue{name: "exclude", value: exclude})
	}
	return values
}

func resolveAddSelection(options addOptions, arguments []string) (addSelection, error) {
	selection := addSelection{source: sourceFiles}
	if options.presetSet {
		selected, err := preset.Lookup(options.preset)
		if err != nil {
			return addSelection{}, urfave.Exit(err.Error(), 1)
		}
		selection.preset = &selected
		selection.source = string(selected.Source)
	}
	if options.sourceSet && selection.source != options.source {
		if selection.preset != nil {
			return addSelection{}, usageExit(
				"preset " + escapeField(selection.preset.ID) + " declares source " +
					escapeField(string(selection.preset.Source)) + ", not " + escapeField(options.source),
			)
		}
		selection.source = options.source
	}
	if selection.source == sourceGNOME {
		return resolveGNOMEAddSelection(options, selection, arguments)
	}
	return resolveFilesAddSelection(options, selection, arguments)
}

func resolveGNOMEAddSelection(
	options addOptions,
	selection addSelection,
	arguments []string,
) (addSelection, error) {
	if len(arguments) != 0 {
		return addSelection{}, usageExit("targets add --source gnome takes no selection path")
	}
	if !options.idSet {
		return addSelection{}, usageExit("targets add --source gnome requires --id")
	}
	if selection.preset != nil && len(options.categories) != 0 {
		return addSelection{}, usageExit("targets add takes --preset or --category, not both")
	}
	if selection.preset == nil && len(options.categories) == 0 {
		return addSelection{}, usageExit("targets add --source gnome requires --preset or --category")
	}
	if len(options.excludes) != 0 {
		return addSelection{}, usageExit("targets add --source gnome does not take --exclude")
	}
	if selection.preset != nil {
		selection.categories = append([]string(nil), selection.preset.Categories...)
		return selection, nil
	}
	selection.categories = append([]string(nil), options.categories...)
	return selection, nil
}

func resolveFilesAddSelection(options addOptions, selection addSelection, arguments []string) (
	addSelection,
	error,
) {
	if len(options.categories) != 0 {
		return addSelection{}, usageExit("targets add --category requires --source gnome")
	}
	if selection.preset != nil {
		if len(arguments) != 0 {
			return addSelection{}, usageExit("targets add takes a selection path or --preset, not both")
		}
		if _, err := filesPresetRoot(selection.preset); err != nil {
			return addSelection{}, err
		}
		return selection, nil
	}
	if len(arguments) != 1 {
		return addSelection{}, usageExit("targets add requires exactly one selection path")
	}
	if !filepath.IsAbs(arguments[0]) {
		return addSelection{}, usageExit("selection path must be absolute")
	}
	selection.path = arguments[0]
	return selection, nil
}

func validMode(mode config.Mode) bool {
	return mode == config.AutoApply || mode == config.Review || mode == config.BackupOnly
}

func removeTarget(id string, current config.Config) (config.Config, string, error) {
	index := -1
	for i, target := range current.Targets {
		if target.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return current, "", urfave.Exit("unknown target "+escapeField(id), 1)
	}
	current.Targets = append(current.Targets[:index], current.Targets[index+1:]...)
	return current, "removed " + escapeField(id) + "\n", nil
}

func setTargetMode(id string, mode config.Mode, current config.Config) (config.Config, string, error) {
	if !validMode(mode) {
		return current, "", urfave.Exit("invalid target mode "+escapeField(string(mode)), 1)
	}
	for i := range current.Targets {
		if current.Targets[i].ID != id {
			continue
		}
		current.Targets[i].Mode = mode
		return current, fmt.Sprintf("mode for %s set to %s\n", escapeField(id), escapeField(string(mode))), nil
	}
	return current, "", urfave.Exit("unknown target "+escapeField(id), 1)
}

func listGNOMECategories() (string, error) {
	catalog, err := matrix.Categories()
	if err != nil {
		return "", urfave.Exit("cannot read the GNOME category catalog", 1)
	}
	var output strings.Builder
	for _, category := range catalog {
		fmt.Fprintf(&output, "%s\tkeys=%d\n", escapeField(category.ID), len(category.Keys))
	}
	return output.String(), nil
}

func approveCategories(command *urfave.Command) ([]string, error) {
	presetID := command.String("preset")
	presetSet := command.IsSet("preset")
	if presetSet && presetID == "" {
		return nil, usageExit("missing value for --preset")
	}
	categories := command.StringSlice("category")
	if slices.Contains(categories, "") {
		return nil, usageExit("missing value for --category")
	}
	if presetSet && len(categories) != 0 {
		return nil, usageExit("targets approve takes --preset or --category, not both")
	}
	if !presetSet && len(categories) == 0 {
		return nil, usageExit("targets approve requires --preset or --category")
	}
	if !presetSet {
		return categories, nil
	}
	selected, err := preset.Lookup(presetID)
	if err != nil {
		return nil, urfave.Exit(err.Error(), 1)
	}
	if selected.Source != model.SourceGNOME {
		return nil, urfave.Exit("preset "+escapeField(selected.ID)+" is not a GNOME preset", 1)
	}
	return selected.Categories, nil
}

func approveGNOMETarget(id string, categories []string, current config.Config) (config.Config, string, error) {
	policy, err := config.ApprovedGNOMEPolicy(categories)
	if err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	summary := gnomePolicySummary(policy)
	for index := range current.Targets {
		target := current.Targets[index]
		if target.ID != id {
			continue
		}
		if target.Source != model.SourceGNOME {
			return current, "", urfave.Exit("target "+escapeField(id)+" is not a GNOME settings target", 1)
		}
		if sameGNOMEPolicy(target.GNOMEPolicy, policy) {
			return current, "already approved " + escapeField(id) + " (" + summary + ")\n", nil
		}
		current.Targets[index].GNOMEPolicy = &policy
		return current, "approved " + escapeField(id) + " (" + summary + ")\n", nil
	}
	return current, "", urfave.Exit(
		"unknown target "+escapeField(id)+"; use 'targets add --source gnome' to create it",
		1,
	)
}

func sameGNOMEPolicy(existing *config.GNOMEPolicy, wanted config.GNOMEPolicy) bool {
	if existing == nil {
		return false
	}
	provided := append([]string(nil), existing.Categories...)
	sort.Strings(provided)
	return existing.Approval == wanted.Approval &&
		existing.MatrixVersion == wanted.MatrixVersion &&
		existing.KeyDigest == wanted.KeyDigest &&
		sameStrings(provided, wanted.Categories)
}

const targetConfigUpdateAttempts = 3

func updateTargetsConfig(
	ctx context.Context,
	env func(string) string,
	update func(platform.Paths, config.Config) (config.Config, string, error),
) (string, error) {
	paths, err := platform.Resolve(env)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	store, err := state.Open(paths)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	defer store.Close()
	coordinator, err := service.NewCoordinator(
		service.Dependencies{Config: service.FileConfigPort{Paths: paths}, State: store},
	)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	snapshot, err := config.OpenSnapshot(paths)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	previous := cloneTargetConfig(snapshot.Config)
	updated, unchanged, err := update(paths, snapshot.Config)
	if err != nil {
		return "", err
	}
	if reflect.DeepEqual(updated, previous) {
		return unchanged, nil
	}
	var output string
	err = retryConfigStale(targetConfigUpdateAttempts, func() error {
		output = ""
		_, err := coordinator.UpdateConfig(ctx, func(current config.Config) (config.Config, error) {
			next, result, updateErr := update(paths, current)
			output = result
			return next, updateErr
		})
		return err
	})
	if err != nil {
		return "", err
	}
	return output, nil
}

func cloneTargetConfig(current config.Config) config.Config {
	cloned := current
	cloned.Targets = make([]config.Target, len(current.Targets))
	for index, target := range current.Targets {
		if target.Root != nil {
			root := *target.Root
			root.Exclude = append([]string(nil), target.Root.Exclude...)
			target.Root = &root
		}
		if target.GNOMEPolicy != nil {
			policy := *target.GNOMEPolicy
			policy.Categories = append([]string(nil), target.GNOMEPolicy.Categories...)
			target.GNOMEPolicy = &policy
		}
		cloned.Targets[index] = target
	}
	return cloned
}

func retryConfigStale(attempts int, run func() error) error {
	var err error
	for range attempts {
		if err = run(); !errors.Is(err, config.ErrConfigStale) {
			return err
		}
	}
	return err
}

func escapeErrorMessage(value string) string {
	var escaped strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&escaped, "\\x%02X", r)
		} else {
			escaped.WriteRune(r)
		}
	}
	return escaped.String()
}

func escapeField(value string) string {
	var escaped strings.Builder
	for _, r := range value {
		switch {
		case r == '\\':
			escaped.WriteString("\\\\")
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&escaped, "\\x%02X", r)
		default:
			escaped.WriteRune(r)
		}
	}
	return escaped.String()
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameStringSet(a, b []string) bool {
	left := append([]string(nil), a...)
	right := append([]string(nil), b...)
	sort.Strings(left)
	sort.Strings(right)
	return sameStrings(left, right)
}

func sameRoot(a, b *config.Root) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Base == b.Base && a.Path == b.Path && a.Kind == b.Kind
}

func existingExcludes(root *config.Root) []string {
	if root == nil {
		return nil
	}
	return root.Exclude
}
