package syncengine

import (
	"context"

	"github.com/lamb-systems/dottie/internal/model"
)

type SettingValue struct {
	Present  bool
	Type     string
	Text     string
	Writable bool
}

type SettingsBackend interface {
	Observe(context.Context, model.EntryKey) (SettingValue, error)
	Canonicalize(context.Context, model.EntryKey, string, string) (SettingValue, error)
	Set(context.Context, model.EntryKey, string, string) error
	Reset(context.Context, model.EntryKey) error
}
