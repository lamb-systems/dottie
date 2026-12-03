package publicationstate

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
)

const (
	layoutBindingDID      = "did:plc:abcdefghijklmnopqrstuvwx"
	layoutBindingVaultB64 = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	layoutBindingProfile  = "systems.lamb.dottie.vaultSnapshotV2+systems.lamb.dottie.vaultHeadV2;schemaVersion=2"
)

func layoutBinding() Binding {
	binding := Binding{
		AccountDID: layoutBindingDID,
		Backend:    BackendPublicRepo,
		Repository: "at://" + layoutBindingDID,
		Vault:      [32]byte{0x01},
	}
	return binding
}

func TestBindingKeyLayoutWireIsByteCompatibleForOriginalAndExplicitForExtra(t *testing.T) {
	original := layoutBinding()
	encoded, err := encodeBinding(original)
	require.NoError(t, err)
	assert.True(t,
		bytes.Equal(encoded, []byte(
			`{"accountDid":"`+layoutBindingDID+`","backend":"public-repo","repository":"at://`+layoutBindingDID+
				`","vault":"`+layoutBindingVaultB64+`","profile":"`+layoutBindingProfile+`"}`,
		)),
		"original binding encoding changed: %s",
		encoded,
	)

	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	encodedExtra, err := encodeBinding(extra)
	require.NoError(t, err)
	assert.True(t,
		bytes.Equal(encodedExtra, []byte(
			`{"accountDid":"`+layoutBindingDID+`","backend":"public-repo","repository":"at://`+layoutBindingDID+
				`","vault":"`+layoutBindingVaultB64+`","profile":"`+layoutBindingProfile+
				`","layout":"extra"}`,
		)),
		"extra binding encoding changed: %s",
		encodedExtra,
	)

	for _, test := range []struct {
		name    string
		encoded []byte
		want    publication.KeyLayout
	}{{"original", encoded, publication.KeyLayoutOriginal}, {"extra", encodedExtra, publication.KeyLayoutExtra}} {
		t.Run(test.name, func(t *testing.T) {
			var wire bindingWire
			require.NoError(t, strictJSON(test.encoded, &wire))
			decoded, err := bindingFromWire(wire)
			require.NoError(t, err)
			assert.Equal(t, test.want, decoded.KeyLayout)
			reencoded, err := encodeBinding(decoded)
			require.NoError(t, err)
			assert.Equal(t, test.encoded, reencoded)
		})
	}

	require.Error(t, strictJSON(
		[]byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`"`,
				`"profile":"`+layoutBindingProfile+`","layout":""`,
				1,
			),
		),
		&bindingWire{},
	))
	var explicitOriginal bindingWire
	require.NoError(t, strictJSON(
		[]byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`"`,
				`"profile":"`+layoutBindingProfile+`","layout":"original"`,
				1,
			),
		),
		&explicitOriginal,
	))
	_, err = bindingFromWire(explicitOriginal)
	require.Error(t, err)
	require.Error(t, strictJSON(
		[]byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`"`,
				`"profile":"`+layoutBindingProfile+`","layout":"extra","layout":"extra"`,
				1,
			),
		),
		&bindingWire{},
	))
}

func TestBindingDirectJSONOmitsOriginalLayout(t *testing.T) {
	original := layoutBinding()
	encoded, err := canonicalJSON(original)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), `"layout"`)

	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	encodedExtra, err := canonicalJSON(extra)
	require.NoError(t, err)
	assert.Contains(t, string(encodedExtra), `"layout":"extra"`)
}

func TestBindingKeyLayoutIsPartOfBindingIdentity(t *testing.T) {
	original := layoutBinding()
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	assert.False(t, sameBinding(original, extra))
	assert.True(t, sameBinding(original, original))
	assert.True(t, sameBinding(extra, extra))
}

func TestReadBindingAcceptsLegacyFiveFieldRowAndRejectsCorruptLayout(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	binding := layoutBinding()
	store, err := Open(directory, binding)
	require.NoError(t, err)
	legacy := []byte(`{"accountDid":"` + layoutBindingDID + `","backend":"public-repo","repository":"at://` +
		layoutBindingDID + `","vault":"` + layoutBindingVaultB64 + `","profile":"` + layoutBindingProfile + `"}`)
	_, err = store.conn.ExecContext(context.Background(), "UPDATE store_meta SET value=? WHERE key='binding'", legacy)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	read, err := ReadBinding(directory)
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutOriginal, read.KeyLayout)
	assert.Equal(t, binding.Vault, read.Vault)

	store, err = Open(directory, binding)
	require.NoError(t, err)
	corrupt := []byte(
		strings.Replace(
			string(legacy),
			`"profile":"`+layoutBindingProfile+`"`,
			`"profile":"`+layoutBindingProfile+`","layout":"future"`,
			1,
		),
	)
	_, err = store.conn.ExecContext(context.Background(), "UPDATE store_meta SET value=? WHERE key='binding'", corrupt)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	_, err = ReadBinding(directory)
	requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonSchema)
}

func TestOpenAndInspectKeepBindingKeyLayoutIdentity(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	extra := layoutBinding()
	extra.KeyLayout = publication.KeyLayoutExtra
	store, err := Open(directory, extra)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	read, err := ReadBinding(directory)
	require.NoError(t, err)
	assert.Equal(t, publication.KeyLayoutExtra, read.KeyLayout)

	original := layoutBinding()
	_, err = Open(directory, original)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	_, err = Inspect(context.Background(), directory, original)
	requireErrorMetadata(t, err, ErrInvalid, StageInspect, ReasonBinding)

	store, err = Open(directory, extra)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func TestReadBindingDirectoriesReportsThePersistedKeyLayout(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(root, 0o700))
	require.NoError(t, os.Chmod(root, 0o700))
	original := layoutBinding()
	extra := original
	extra.Vault = [32]byte{0x02}
	extra.KeyLayout = publication.KeyLayoutExtra
	namedOriginal := original
	namedOriginal.Vault = [32]byte{0x04}
	createBindingDirectory(t, root, original)
	createBindingDirectory(t, root+"/"+hex.EncodeToString(extra.Vault[:]), extra)
	createBindingDirectory(t, root+"/"+hex.EncodeToString(namedOriginal.Vault[:]), namedOriginal)

	directories, err := ReadBindingDirectories(root)
	require.NoError(t, err)
	require.Len(t, directories, 3)
	assert.Equal(t, publication.KeyLayoutOriginal, directories[0].Binding.KeyLayout)
	assert.Equal(t, publication.KeyLayoutExtra, directories[1].Binding.KeyLayout)
	assert.Equal(t, extra.Vault, directories[1].Binding.Vault)
	assert.Equal(t, publication.KeyLayoutOriginal, directories[2].Binding.KeyLayout)
	assert.Equal(t, namedOriginal.Vault, directories[2].Binding.Vault)
}

func TestBindingKeyLayoutRejectsUnsupportedValues(t *testing.T) {
	binding := layoutBinding()
	binding.KeyLayout = "future"
	encoded, err := encodeBinding(binding)
	require.NoError(t, err)
	var wire bindingWire
	require.NoError(t, strictJSON(encoded, &wire))
	_, err = bindingFromWire(wire)
	require.Error(t, err)
	assert.True(t, bytes.Contains(encoded, []byte(`"layout":"future"`)))
}

func TestBindingKeyLayoutSpacesIsOriginalOnly(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Chmod(directory, 0o700))
	original := Binding{
		AccountDID: layoutBindingDID,
		Backend:    BackendSpaces,
		Repository: "at://" + layoutBindingDID + "/systems.lamb.dottie.vaultSnapshotV2/self",
		Vault:      [32]byte{0x03},
	}
	store, err := Open(directory, original)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	read, err := ReadBinding(directory)
	require.NoError(t, err)
	assert.Equal(t, original, read)

	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	_, err = Open(directory, extra)
	requireErrorMetadata(t, err, ErrInvalid, StageOpen, ReasonBinding)
	_, err = Inspect(context.Background(), directory, extra)
	requireErrorMetadata(t, err, ErrInvalid, StageInspect, ReasonBinding)
}

func TestReadBindingRejectsNonCanonicalLayoutFields(t *testing.T) {
	extra := layoutBinding()
	extra.KeyLayout = publication.KeyLayoutExtra
	encoded, err := encodeBinding(extra)
	require.NoError(t, err)
	tests := map[string][]byte{
		"empty": []byte(strings.Replace(string(encoded), `"layout":"extra"`, `"layout":""`, 1)),
		"null":  []byte(strings.Replace(string(encoded), `"layout":"extra"`, `"layout":null`, 1)),
		"duplicate": []byte(
			strings.Replace(string(encoded), `"layout":"extra"`, `"layout":"extra","layout":"extra"`, 1),
		),
		"reordered": []byte(
			strings.Replace(
				string(encoded),
				`"profile":"`+layoutBindingProfile+`","layout":"extra"`,
				`"layout":"extra","profile":"`+layoutBindingProfile+`"`,
				1,
			),
		),
	}
	for name, corrupt := range tests {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			require.NoError(t, os.MkdirAll(directory, 0o700))
			require.NoError(t, os.Chmod(directory, 0o700))
			store, err := Open(directory, extra)
			require.NoError(t, err)
			_, err = store.conn.ExecContext(
				context.Background(),
				"UPDATE store_meta SET value=? WHERE key='binding'",
				corrupt,
			)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			_, err = ReadBinding(directory)
			requireErrorMetadata(t, err, ErrSchema, StageInspect, ReasonSchema)
		})
	}
}

func TestAttemptHistoryEncodingKeepsOriginalLayoutBytes(t *testing.T) {
	binding := layoutBinding()
	original := Attempt{CapturedFloor: &Floor{Binding: binding}}
	encoded, err := canonicalJSON(original)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), `"layout"`)

	extraBinding := binding
	extraBinding.KeyLayout = publication.KeyLayoutExtra
	extra := Attempt{CapturedFloor: &Floor{Binding: extraBinding}}
	extraEncoded, err := canonicalJSON(extra)
	require.NoError(t, err)
	assert.Contains(t, string(extraEncoded), `"layout":"extra"`)
	assert.Equal(t, string(encoded), strings.Replace(string(extraEncoded), `,"layout":"extra"`, "", 1))
}
