package state

import (
	"errors"
	"fmt"
	"strings"
)

const LatestSchemaVersion = 17
const MaxVaultSelections = 4096
const MaxDeviceIDBytes = 255

var ErrStateLocked = errors.New("state is already locked")
var ErrUnsupportedSchema = errors.New("unsupported state schema")
var ErrVaultSelectionExists = errors.New("vault selection already exists")
var ErrVaultSelectionNotFound = errors.New("vault selection not found")
var ErrVaultSelectionAmbiguous = errors.New("multiple local vault selections require an explicit vault")

type VaultSelection struct {
	Vault      [32]byte
	DeviceID   string
	RecordedAt int64
}

func validateID(value, name string) error {
	if value == "" || strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("invalid %s", name)
	}
	return nil
}
