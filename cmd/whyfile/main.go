package main

import "os"

func main() {
	ec := run(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(int(ec))
}
