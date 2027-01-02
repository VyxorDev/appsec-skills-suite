package main
import "path/filepath"
func cfg(base string) string { return filepath.Join(base, "sub", "app.yml") }
