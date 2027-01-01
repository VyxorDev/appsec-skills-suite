package main

import "os"

func writeOut(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}
