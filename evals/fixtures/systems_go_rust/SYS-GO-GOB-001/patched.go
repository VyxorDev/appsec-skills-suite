package main

import (
	"encoding/json"
	"io"
)

func dec(r io.Reader) any {
	var v any
	_ = json.NewDecoder(r).Decode(&v)
	return v
}
