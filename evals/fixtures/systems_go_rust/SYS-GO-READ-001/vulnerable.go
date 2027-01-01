package main

import "io"

func readBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(r)
}
