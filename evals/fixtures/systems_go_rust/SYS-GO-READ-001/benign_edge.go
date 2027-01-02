package main
import "io"
func read(r io.Reader) ([]byte, error) { return io.ReadAll(io.LimitReader(r, 1024)) }
