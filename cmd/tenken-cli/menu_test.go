package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSplitCommaList(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"empty string yields no items", "", nil},
		{"single item", "payments-api", []string{"payments-api"}},
		{"comma-separated with surrounding whitespace", " payments-api ,  infra-terraform  ", []string{"payments-api", "infra-terraform"}},
		{"blank entries between commas are dropped", "payments-api,,infra-terraform,", []string{"payments-api", "infra-terraform"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := splitCommaList(tt.input); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitCommaList(%q) = %#v, want %#v", tt.input, got, tt.want)
			}
		})
	}
}

func TestYamlFilesIn(t *testing.T) {
	tests := []struct {
		name  string
		files []string // created in the temp dir; a "/" makes a subdirectory
		want  []string // base names, relative to the temp dir
	}{
		{"no yaml files yields nil", []string{"README.md"}, nil},
		{"yaml and yml files are listed, sorted", []string{"b.yml", "a.yaml", "README.md"}, []string{"a.yaml", "b.yml"}},
		{"dotfiles are skipped", []string{".goreleaser.yaml", ".hidden.yml", "example-policy.yml"}, []string{"example-policy.yml"}},
		{"subdirectory contents are not globbed", []string{"sub/inner.yaml", "top.yaml"}, []string{"top.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tt.files {
				path := filepath.Join(dir, f)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			got, err := yamlFilesIn(dir)
			if err != nil {
				t.Fatalf("yamlFilesIn(%q) returned error: %v", dir, err)
			}
			var want []string
			for _, w := range tt.want {
				want = append(want, filepath.Join(dir, w))
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("yamlFilesIn(%q) = %#v, want %#v", dir, got, want)
			}
		})
	}
}

func TestMatchingYAMLPathsSkipsDotfiles(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{".goreleaser.yaml", "example-policy.yml"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got := matchingYAMLPaths(filepath.Join(dir, "ex"))
	want := []string{filepath.Join(dir, "example-policy.yml")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("matchingYAMLPaths(%q) = %#v, want %#v", filepath.Join(dir, "ex"), got, want)
	}
}

func TestRemoveString(t *testing.T) {
	tests := []struct {
		name  string
		items []string
		s     string
		want  []string
	}{
		{"removes the only match", []string{"generic-password"}, "generic-password", []string{}},
		{"removes matches, keeps order of the rest", []string{"generic-password", "generic-api-key", "aws-access-key"}, "generic-password", []string{"generic-api-key", "aws-access-key"}},
		{"no match leaves items unchanged", []string{"generic-api-key"}, "generic-password", []string{"generic-api-key"}},
		{"nil input yields empty, not nil", nil, "generic-password", []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := removeString(tt.items, tt.s); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("removeString(%#v, %q) = %#v, want %#v", tt.items, tt.s, got, tt.want)
			}
		})
	}
}
