package main

import (
	"encoding/gob"
	"io"
)

func dec(r io.Reader) any {
	var v any
	_ = gob.NewDecoder(r).Decode(&v)
	return v
}
