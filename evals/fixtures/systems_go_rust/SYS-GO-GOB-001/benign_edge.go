package main

import (
	"encoding/json"
	"io"
)

func decodeMessage(r io.Reader, out any) error {
	return json.NewDecoder(io.LimitReader(r, 65536)).Decode(out)
}
