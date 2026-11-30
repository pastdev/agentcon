package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewLoader(t *testing.T) {
	tester := func(t *testing.T) {
		t.Helper()
		loader := NewLoader()
		cfg, err := loader.Config()
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Empty(t, cfg.Agents)
	}

	t.Run("returns an empty config", func(t *testing.T) {
		tester(t)
	})
}

func TestLoaderOverlayDirs(t *testing.T) {
	type testCase struct {
		args []string
		want func(xdg, flagDir string) []string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		flagDir := t.TempDir()
		args := make([]string, 0, len(tc.args))
		for _, a := range tc.args {
			if a == "FLAGDIR" {
				a = flagDir
			}
			if a == "FLAGFILE" {
				a = filepath.Join(flagDir, "agentcon.yaml")
			}
			args = append(args, a)
		}

		loader := NewLoader()
		var got []string
		root := &cobra.Command{
			Use: "agentcon",
			RunE: func(_ *cobra.Command, _ []string) error {
				cfg, err := loader.Config()
				if err != nil {
					return err
				}
				got = cfg.OverlayDirs
				return nil
			},
		}
		loader.AddFlags(root)
		root.SetArgs(args)
		err := root.Execute()
		require.NoError(t, err)
		assert.Equal(t, tc.want(xdg, flagDir), got)
	}

	t.Run("no flags uses the default dirs", func(t *testing.T) {
		tester(t, testCase{
			want: func(xdg, _ string) []string {
				return []string{
					SystemConfigDir,
					filepath.Join(xdg, "agentcon.d"),
					resolveOverlayDir(DirectoryConfigDir),
				}
			},
		})
	})
	t.Run("config dir replaces the default dirs", func(t *testing.T) {
		tester(t, testCase{
			args: []string{"-d", "FLAGDIR"},
			want: func(_, flagDir string) []string { return []string{flagDir} },
		})
	})
	t.Run("config file uses its dir", func(t *testing.T) {
		tester(t, testCase{
			args: []string{"-c", "FLAGFILE"},
			want: func(_, flagDir string) []string { return []string{flagDir} },
		})
	})
}

func TestLoaderSplitBouncer(t *testing.T) {
	type testCase struct {
		files     map[string]string
		wantRules map[string][]string
		wantErr   string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		dir := t.TempDir()
		for name, content := range tc.files {
			path := filepath.Join(dir, filepath.FromSlash(name))
			err := os.MkdirAll(filepath.Dir(path), 0o700)
			require.NoError(t, err)
			err = os.WriteFile(path, []byte(content), 0o600)
			require.NoError(t, err)
		}

		loader := NewLoader()
		var cfg *Config
		root := &cobra.Command{
			Use:           "agentcon",
			SilenceErrors: true,
			SilenceUsage:  true,
			RunE: func(_ *cobra.Command, _ []string) error {
				var err error
				cfg, err = loader.Config()
				return err
			},
		}
		loader.AddFlags(root)
		root.SetArgs([]string{"-d", dir})
		err := root.Execute()
		if tc.wantErr != "" {
			require.ErrorContains(t, err, tc.wantErr)
			return
		}
		require.NoError(t, err)

		doc, err := cfg.bouncerByName("default")
		require.NoError(t, err)
		got := map[string][]string{}
		for _, svc := range doc.Profiles["dev"].HTTP {
			rules := []string{}
			for _, r := range svc.Rules {
				rule := r.Action + " " + r.Path
				for _, f := range r.Filters {
					rule += " " + f.Path
				}
				rules = append(rules, rule)
			}
			got[svc.Name] = rules
		}
		assert.Equal(t, tc.wantRules, got)
	}

	// files lays out a split policy whose fragments end in ext.
	files := func(ext string) map[string]string {
		return map[string]string{
			"agentcon.yaml": `
bouncers:
  default:
    default_profile: dev
    profiles:
      dev:
        http:
          - '{{ import "gitlab` + ext + `" }}'
          - name: github
            hosts: [api.github.com]
            rules:
              - '{{ importItems "github-rules` + ext + `" }}'
              - action: deny
                path: /**
`,
			"gitlab" + ext: `
name: gitlab
hosts: [gitlab.example.com]
rules:
  - action: allow
    path: /api/v4/projects
    filters: [ts/gitlab/guard.ts]
`,
			"github-rules" + ext: "- {action: allow, path: /repos/a/**}\n- {action: ask, path: /repos/b/**}\n",
			"ts/gitlab/guard.ts": "export default function () {}\n",
		}
	}
	split := map[string][]string{
		"gitlab": {"allow /api/v4/projects ts/gitlab/guard.ts"},
		"github": {"allow /repos/a/**", "ask /repos/b/**", "deny /**"},
	}

	t.Run(".yaml.import fragments are imported, not loaded", func(t *testing.T) {
		tester(t, testCase{files: files(".yaml.import"), wantRules: split})
	})
	t.Run(".import.yaml fragments excluded by .configloader are imported, not loaded", func(t *testing.T) {
		f := files(".import.yaml")
		f[".configloader"] = `exclude: ["*.import.yaml"]` + "\n"
		tester(t, testCase{files: f, wantRules: split})
	})
}
