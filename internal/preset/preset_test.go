package preset

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/model"
)

func TestCatalogCompilesSortsAndDeepCopies(t *testing.T) {
	catalog, err := Catalog()
	require.NoError(t, err)
	require.NotEmpty(t, catalog)
	ids := make([]string, len(catalog))
	for i, preset := range catalog {
		ids[i] = preset.ID
		require.NoError(t, validatePreset(preset))
	}
	assert.Equal(t, []string{"gnome", "kitty", "neovim", "sway"}, ids)

	neovim, err := Lookup("neovim")
	require.NoError(t, err)
	require.Len(t, neovim.Roots, 1)
	require.Len(t, neovim.Roots[0].Exclude, 2)
	require.NotEmpty(t, neovim.Notes)
	neovim.Roots[0].Path = "changed"
	neovim.Roots[0].Exclude[0] = "changed"
	neovim.Notes[0] = "changed"
	gnome, err := Lookup("gnome")
	require.NoError(t, err)
	require.NotEmpty(t, gnome.Categories)
	gnome.Categories[0] = "changed"

	freshNeovim, err := Lookup("neovim")
	require.NoError(t, err)
	assert.Equal(t, "nvim", freshNeovim.Roots[0].Path)
	assert.Equal(t, ".git", freshNeovim.Roots[0].Exclude[0])
	assert.NotEqual(t, "changed", freshNeovim.Notes[0])
	freshGNOME, err := Lookup("gnome")
	require.NoError(t, err)
	assert.Equal(t, "appearance", freshGNOME.Categories[0])
}

func TestNeovimIsExactlyOneDirectoryRoot(t *testing.T) {
	preset, err := Lookup("neovim")
	require.NoError(t, err)
	assert.Equal(t, model.SourceFiles, preset.Source)
	require.Len(t, preset.Roots, 1)
	assert.Equal(
		t,
		Root{
			Base:    model.RootXDGConfig,
			Path:    "nvim",
			Kind:    model.SelectionDirectory,
			Exclude: []string{".git", ".git/**"},
		},
		preset.Roots[0],
	)
	assert.Empty(t, preset.Categories)
}

func TestLookupUnknownListsKnownIDsSorted(t *testing.T) {
	_, err := Lookup("missing")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrUnknownPreset)
	assert.Contains(t, err.Error(), "gnome, kitty, neovim, sway")
}

func TestCatalogRejectsDuplicateIDs(t *testing.T) {
	one := "schema_version=1\nid=\"same\"\nname=\"one\"\nsource=\"files\"\nrisk=\"executable-config\"\n[[roots]]\nbase=\"home\"\npath=\"one\"\nkind=\"directory\"\n"
	two := strings.ReplaceAll(one, "name=\"one\"", "name=\"two\"")
	_, err := readCatalog(fstest.MapFS{
		"data/one.toml": &fstest.MapFile{Data: []byte(one)},
		"data/two.toml": &fstest.MapFile{Data: []byte(two)},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `preset "same" key "id"`)
}

func TestClosedSchemaAndPresetValidation(t *testing.T) {
	base := "schema_version=1\nid=\"sample\"\nname=\"Sample\"\nsource=\"files\"\nrisk=\"executable-config\"\n[[roots]]\nbase=\"home\"\npath=\"sample\"\nkind=\"directory\"\n"
	cases := []struct {
		name string
		text string
		key  string
	}{
		{
			name: "top level unknown key",
			text: strings.Replace(base, "[[roots]]", "command = \"run\"\n[[roots]]", 1),
			key:  "command",
		},
		{
			name: "nested reload",
			text: strings.Replace(base, "kind=\"directory\"", "kind=\"directory\"\nreload = true", 1),
			key:  "roots.reload",
		},
		{
			name: "nested command",
			text: strings.Replace(base, "kind=\"directory\"", "kind=\"directory\"\ncommand = \"run\"", 1),
			key:  "roots.command",
		},
		{
			name: "nested follow",
			text: strings.Replace(base, "kind=\"directory\"", "kind=\"directory\"\nfollow = true", 1),
			key:  "roots.follow",
		},
		{
			name: "unsupported schema",
			text: strings.Replace(base, "schema_version=1", "schema_version=2", 1),
			key:  "schema_version",
		},
		{name: "unknown source", text: strings.Replace(base, "source=\"files\"", "source=\"other\"", 1), key: "source"},
		{
			name: "unknown risk",
			text: strings.Replace(base, "risk=\"executable-config\"", "risk=\"unknown\"", 1),
			key:  "risk",
		},
		{name: "files without roots", text: strings.Split(base, "[[roots]]")[0], key: "roots"},
		{
			name: "GNOME with roots",
			text: strings.Replace(base, "source=\"files\"", "source=\"gnome\"", 1),
			key:  "roots",
		},
		{
			name: "GNOME without categories",
			text: strings.Split(strings.Replace(base, "source=\"files\"", "source=\"gnome\"", 1), "[[roots]]")[0],
			key:  "categories",
		},
		{
			name: "GNOME with unknown category",
			text: strings.Split(strings.Replace(base, "source=\"files\"", "source=\"gnome\"", 1), "[[roots]]")[0] + "categories = [\"wallpaper\"]\n",
			key:  "categories",
		},
		{
			name: "invalid exclude",
			text: strings.Replace(base, "kind=\"directory\"", "kind=\"directory\"\nexclude = [\"{a,b}\"]", 1),
			key:  "exclude",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := decodePreset([]byte(test.text))
			require.Error(t, err)
			assert.Contains(t, err.Error(), `preset "sample"`)
			assert.Contains(t, err.Error(), test.key)
		})
	}
}

func TestDecodePresetErrorNamesPresetAndKey(t *testing.T) {
	text := "schema_version=1\nid=\"broken\"\nname=\"Broken\"\nsource=\"files\"\nrisk=\"unknown\"\n[[roots]]\nbase=\"home\"\npath=\"sample\"\nkind=\"directory\"\n"
	_, err := decodePreset([]byte(text))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `preset "broken" key "risk"`)
}

func TestClonePresetIsDeep(t *testing.T) {
	original, err := Lookup("neovim")
	require.NoError(t, err)
	require.Len(t, original.Roots, 1)
	require.NotEmpty(t, original.Roots[0].Exclude)
	require.NotEmpty(t, original.Notes)

	cloned := clonePreset(original)
	cloned.Roots[0].Path = "changed"
	cloned.Roots[0].Exclude[0] = "changed"
	cloned.Notes[0] = "changed"

	require.Len(t, original.Roots, 1)
	require.Equal(t, "nvim", original.Roots[0].Path)
	require.Equal(t, ".git", original.Roots[0].Exclude[0])
	require.NotEqual(t, "changed", original.Notes[0])

	gnome, err := Lookup("gnome")
	require.NoError(t, err)
	require.NotEmpty(t, gnome.Categories)
	clonedGNOME := clonePreset(gnome)
	clonedGNOME.Categories[0] = "changed"
	require.NotEqual(t, "changed", gnome.Categories[0])
}
