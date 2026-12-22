package gorgon

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var rawVersion string

// Version returns the semantic version of gorgon.
func Version() string {
	v := strings.TrimSpace(rawVersion)
	if v == "" {
		return "0.1.0-dev"
	}
	return v
}
