package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func inspect(name string) error {
	clean := filepath.Clean(name)
	info, err := os.Stat(clean)
	if err != nil {
		return err
	}
	fmt.Println(info.Name(), info.Size())
	return nil
}
