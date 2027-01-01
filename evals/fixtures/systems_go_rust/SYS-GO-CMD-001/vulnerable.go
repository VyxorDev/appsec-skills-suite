package main

import "os/exec"

func run(arg string) error {
	return exec.Command("sh", "-c", arg).Run()
}
