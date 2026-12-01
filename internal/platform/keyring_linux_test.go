package platform

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeKeyringBackend struct {
	items map[string][]byte
	err   error
}

func (f *fakeKeyringBackend) Save(_ context.Context, name string, payload []byte) error {
	if f.err != nil {
		return f.err
	}
	f.items[name] = append([]byte(nil), payload...)
	return nil
}

func (f *fakeKeyringBackend) Load(_ context.Context, name string) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	payload, ok := f.items[name]
	if !ok {
		return nil, ErrKeyringItemNotFound
	}
	return append([]byte(nil), payload...), nil
}

func (f *fakeKeyringBackend) Delete(_ context.Context, name string) error {
	if f.err != nil {
		return f.err
	}
	delete(f.items, name)
	return nil
}

func TestKeyringSaveReplacesExistingSameNamedItem(t *testing.T) {
	backend := &fakeKeyringBackend{items: map[string][]byte{"client-did": []byte("old")}}
	keyring, err := NewKeyringWithBackend(backend)
	require.NoError(t, err)
	require.NoError(t, keyring.Save(context.Background(), "client-did", []byte("new")))
	require.Len(t, backend.items, 1, "save did not replace the matching item: %#v", backend.items)
	require.Equal(
		t,
		"new",
		string(backend.items["client-did"]),
		"save did not replace the matching item: %#v",
		backend.items,
	)
	loaded, err := keyring.Load(context.Background(), "client-did")
	require.NoError(t, err, "load = %q, %v", loaded, err)
	require.Equal(t, "new", string(loaded), "load = %q, %v", loaded, err)
	require.NoError(t, keyring.Delete(context.Background(), "client-did"))
	err = keyring.Delete(context.Background(), "client-did")
	require.NoError(t, err, "delete must be idempotent: %v", err)
}

func TestKeyringPreservesLockedAndUnavailableErrors(t *testing.T) {
	for _, failure := range []error{ErrKeyringLocked, ErrKeyringUnavailable} {
		t.Run(failure.Error(), func(t *testing.T) {
			keyring, err := NewKeyringWithBackend(&fakeKeyringBackend{items: map[string][]byte{}, err: failure})
			require.NoError(t, err)
			err = keyring.Save(context.Background(), "item", []byte("secret"))
			require.ErrorIs(t, err, failure, "Save error = %v, want %v", err, failure)
			_, err = keyring.Load(context.Background(), "item")
			require.ErrorIs(t, err, failure, "Load error = %v, want %v", err, failure)
			err = keyring.Delete(context.Background(), "item")
			require.ErrorIs(t, err, failure, "Delete error = %v, want %v", err, failure)
		})
	}
}

func TestKeyringErrorsCarryNoRemoteText(t *testing.T) {
	secret := "opaque-key-material-9f2c"
	hostile := dbus.Error{Name: "org.freedesktop.Secret.Error", Body: []any{secret}}
	for _, err := range []error{
		fmt.Errorf("%w: connect to session bus: %s", ErrKeyringUnavailable, keyringErrorClass(hostile)),
		fmt.Errorf("%w: %s", ErrKeyringUnavailable, keyringErrorClass(hostile)),
	} {
		assert.NotContains(t, err.Error(), secret,
			"a service that echoes a payload in its error body must not leak it into our message")
		assert.Contains(t, err.Error(), "org.freedesktop.Secret.Error",
			"the D-Bus error name is kept, so the failure stays diagnosable")
	}
	assert.Equal(t, "transport", keyringErrorClass(errors.New("plain failure")))
	assert.Equal(t, "context", keyringErrorClass(context.DeadlineExceeded))
}

type fakeKeyringListingBackend struct {
	*fakeKeyringBackend

	prefixes []string
	names    []string
	listErr  error
}

func (f *fakeKeyringListingBackend) ListItems(_ context.Context, prefix string) ([]string, error) {
	f.prefixes = append(f.prefixes, prefix)
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]string(nil), f.names...), nil
}

func TestKeyringListItemsReturnsTheBackendNames(t *testing.T) {
	backend := &fakeKeyringListingBackend{
		fakeKeyringBackend: &fakeKeyringBackend{items: map[string][]byte{}},
		names:              []string{"session:one", "session:two"},
	}
	keyring, err := NewKeyringWithBackend(backend)
	require.NoError(t, err)
	names, err := keyring.ListItems(context.Background(), "session:")
	require.NoError(t, err)
	assert.Equal(t, []string{"session:one", "session:two"}, names)
	assert.Equal(t, []string{"session:"}, backend.prefixes, "the prefix was not passed to the backend")
}

func TestKeyringListItemsRefusesAnEmptyPrefix(t *testing.T) {
	backend := &fakeKeyringListingBackend{
		fakeKeyringBackend: &fakeKeyringBackend{items: map[string][]byte{}},
		names:              []string{"session:one"},
	}
	keyring, err := NewKeyringWithBackend(backend)
	require.NoError(t, err)
	names, err := keyring.ListItems(context.Background(), "")
	require.ErrorIs(t, err, ErrKeyringUnavailable)
	assert.Empty(t, names)
	assert.Empty(t, backend.prefixes, "an empty prefix reached the backend")
}

func TestKeyringListItemsRequiresABackendThatCanList(t *testing.T) {
	keyring, err := NewKeyringWithBackend(&fakeKeyringBackend{items: map[string][]byte{}})
	require.NoError(t, err)
	names, err := keyring.ListItems(context.Background(), "session:")
	require.ErrorIs(t, err, ErrKeyringUnavailable)
	assert.Empty(t, names)
}

func TestKeyringListItemsReportsALockedCollection(t *testing.T) {
	backend := &fakeKeyringListingBackend{
		fakeKeyringBackend: &fakeKeyringBackend{items: map[string][]byte{}},
		listErr:            ErrKeyringLocked,
	}
	keyring, err := NewKeyringWithBackend(backend)
	require.NoError(t, err)
	names, err := keyring.ListItems(context.Background(), "session:")
	require.ErrorIs(t, err, ErrKeyringLocked)
	assert.Empty(t, names)
}
