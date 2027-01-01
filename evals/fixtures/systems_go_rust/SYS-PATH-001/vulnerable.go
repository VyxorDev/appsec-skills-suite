package main

import "path/filepath"

func resolvePath(base, user string) string {
	return filepath.Join(base, user)
}
