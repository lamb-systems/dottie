package state

import (
	"errors"
	"fmt"
	"strings"
)

const LatestSchemaVersion = 18
const MaxVaultSelections = 4096
const MaxDeviceIDBytes = 255
const MaxAccountDIDBytes = 2048

var ErrStateLocked = errors.New("state is already locked")
var ErrUnsupportedSchema = errors.New("unsupported state schema")
var ErrVaultSelectionExists = errors.New("vault selection already exists")
var ErrVaultSelectionNotFound = errors.New("vault selection not found")
var ErrVaultSelectionAmbiguous = errors.New("multiple local vault selections require an explicit vault")
var ErrVaultSelectionAliasExists = errors.New("vault alias is already recorded for another vault")
var ErrVaultSelectionAliasUnscoped = errors.New("a vault alias requires the account it belongs to")

type VaultSelection struct {
	Vault      [32]byte
	DeviceID   string
	RecordedAt int64
	Alias      string
	AccountDID string
}

func validateID(value, name string) error {
	if value == "" || strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("invalid %s", name)
	}
	return nil
}
