//go:build !(darwin || freebsd || openbsd || netbsd)

package main

import (
	"io"
	"os"
)

type completeFn func(line string) (replaceLen int, candidates []string)

type lineEditor struct {
	history []string
	onTab   completeFn
	isTTY   bool
}

func isTerminal(_ *os.File) bool { return false }

func (le *lineEditor) readLine(_ string) (string, error) {
	return "", io.EOF
}
