//go:build !linux || !cgo || !gsettings

package clisettings

import "github.com/lamb-systems/dottie/internal/service"

func ManualGNOMESettings() service.SettingsPort { return nil }
