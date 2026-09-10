package main

import (
	"reflect"
	"testing"
)

func TestSplitRepoNames(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"empty string yields no repos", "", nil},
		{"single repo", "payments-api", []string{"payments-api"}},
		{"comma-separated with surrounding whitespace", " payments-api ,  infra-terraform  ", []string{"payments-api", "infra-terraform"}},
		{"blank entries between commas are dropped", "payments-api,,infra-terraform,", []string{"payments-api", "infra-terraform"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := splitRepoNames(tt.input); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitRepoNames(%q) = %#v, want %#v", tt.input, got, tt.want)
			}
		})
	}
}
