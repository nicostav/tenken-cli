package main

import (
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
