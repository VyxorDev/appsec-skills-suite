package main

import (
	"path/filepath"
	"strings"
)

func resolvePath(base, user string) (string, bool) {
	target := filepath.Clean(filepath.Join(base, user))
	rel, err := filepath.Rel(base, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", false
	}
	return target, true
}
