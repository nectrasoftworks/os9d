//go:build darwin || freebsd || openbsd || netbsd

package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

type completeFn func(line string) (replaceLen int, candidates []string)

type lineEditor struct {
	history []string
	onTab   completeFn
	isTTY   bool
}

func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGETA, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

func makeRaw(fd uintptr) (*syscall.Termios, error) {
	var orig syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGETA, uintptr(unsafe.Pointer(&orig))); errno != 0 {
		return nil, errno
	}
	raw := orig
	raw.Iflag &^= syscall.ICRNL | syscall.IXON | syscall.INPCK | syscall.ISTRIP | syscall.BRKINT
	raw.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.IEXTEN | syscall.ISIG
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCSETA, uintptr(unsafe.Pointer(&raw))); errno != 0 {
		return nil, errno
	}
	return &orig, nil
}

func restoreTerm(fd uintptr, orig *syscall.Termios) {
	if orig != nil {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCSETA, uintptr(unsafe.Pointer(orig)))
	}
}

func commonPrefix(items []string) string {
	if len(items) == 0 {
		return ""
	}
	p := items[0]
	for _, s := range items[1:] {
		i := 0
		for i < len(p) && i < len(s) && p[i] == s[i] {
			i++
		}
		p = p[:i]
	}
	return p
}

func redrawLine(prompt string, buf []byte, cursor int) {
	fmt.Printf("\r\x1b[K%s%s", prompt, string(buf))
	if back := len(buf) - cursor; back > 0 {
		fmt.Printf("\x1b[%dD", back)
	}
}

func (le *lineEditor) readLine(prompt string) (string, error) {
	if !le.isTTY {
		return "", io.EOF
	}
	orig, err := makeRaw(os.Stdin.Fd())
	if err != nil {
		return "", err
	}
	defer restoreTerm(os.Stdin.Fd(), orig)

	fmt.Print(prompt)
	var buf []byte
	cursor := 0
	histIdx := len(le.history)
	saved := ""

	var b [1]byte
	for {
		n, err := os.Stdin.Read(b[:])
		if err != nil || n == 0 {
			fmt.Print("\r\n")
			return "", io.EOF
		}
		c := b[0]
		switch c {
		case '\r', '\n':
			fmt.Print("\r\n")
			line := string(buf)
			if strings.TrimSpace(line) != "" {
				if len(le.history) == 0 || le.history[len(le.history)-1] != line {
					le.history = append(le.history, line)
					if len(le.history) > 200 {
						le.history = le.history[1:]
					}
				}
			}
			return line, nil

		case 3: // Ctrl-C
			fmt.Print("^C\r\n")
			return "", nil

		case 4: // Ctrl-D
			if len(buf) == 0 {
				fmt.Print("\r\n")
				return "", io.EOF
			}
			if cursor < len(buf) {
				buf = append(buf[:cursor], buf[cursor+1:]...)
				redrawLine(prompt, buf, cursor)
			}

		case 1: // Ctrl-A
			cursor = 0
			redrawLine(prompt, buf, cursor)

		case 5: // Ctrl-E
			cursor = len(buf)
			redrawLine(prompt, buf, cursor)

		case 11: // Ctrl-K
			buf = buf[:cursor]
			redrawLine(prompt, buf, cursor)

		case 21: // Ctrl-U
			buf = buf[cursor:]
			cursor = 0
			redrawLine(prompt, buf, cursor)

		case 23: // Ctrl-W
			end := cursor
			for cursor > 0 && buf[cursor-1] == ' ' {
				cursor--
			}
			for cursor > 0 && buf[cursor-1] != ' ' {
				cursor--
			}
			buf = append(buf[:cursor], buf[end:]...)
			redrawLine(prompt, buf, cursor)

		case 12: // Ctrl-L
			fmt.Print("\x1b[2J\x1b[H")
			redrawLine(prompt, buf, cursor)

		case 127, 8: // Backspace / Delete
			if cursor > 0 {
				buf = append(buf[:cursor-1], buf[cursor:]...)
				cursor--
				redrawLine(prompt, buf, cursor)
			}

		case '\t': // Tab completion (queried straight from Mac OS 9)
			if le.onTab != nil && cursor == len(buf) {
				rlen, cands := le.onTab(string(buf))
				if len(cands) == 1 {
					ins := cands[0]
					if rlen <= len(buf) {
						buf = append(buf[:len(buf)-rlen], ins...)
						cursor = len(buf)
						redrawLine(prompt, buf, cursor)
					}
				} else if len(cands) > 1 {
					cp := commonPrefix(cands)
					if len(cp) > rlen && rlen <= len(buf) {
						buf = append(buf[:len(buf)-rlen], cp...)
						cursor = len(buf)
						redrawLine(prompt, buf, cursor)
					} else {
						fmt.Print("\r\n")
						fmt.Print(strings.Join(cands, "  "))
						fmt.Print("\r\n")
						redrawLine(prompt, buf, cursor)
					}
				}
			}

		case 27: // Escape sequence (arrows, Home/End, Delete)
			var seq [2]byte
			n1, err1 := os.Stdin.Read(seq[:1])
			if err1 != nil || n1 == 0 {
				continue
			}
			if seq[0] != '[' {
				continue
			}
			n2, err2 := os.Stdin.Read(seq[1:2])
			if err2 != nil || n2 == 0 {
				continue
			}
			switch seq[1] {
			case 'A': // Up
				if histIdx > 0 {
					if histIdx == len(le.history) {
						saved = string(buf)
					}
					histIdx--
					buf = []byte(le.history[histIdx])
					cursor = len(buf)
					redrawLine(prompt, buf, cursor)
				}
			case 'B': // Down
				if histIdx < len(le.history) {
					histIdx++
					if histIdx == len(le.history) {
						buf = []byte(saved)
					} else {
						buf = []byte(le.history[histIdx])
					}
					cursor = len(buf)
					redrawLine(prompt, buf, cursor)
				}
			case 'C': // Right
				if cursor < len(buf) {
					cursor++
					redrawLine(prompt, buf, cursor)
				}
			case 'D': // Left
				if cursor > 0 {
					cursor--
					redrawLine(prompt, buf, cursor)
				}
			case 'H': // Home
				cursor = 0
				redrawLine(prompt, buf, cursor)
			case 'F': // End
				cursor = len(buf)
				redrawLine(prompt, buf, cursor)
			}

		default:
			if c >= 0x20 && c <= 0x7E {
				buf = append(buf[:cursor], append([]byte{c}, buf[cursor:]...)...)
				cursor++
				redrawLine(prompt, buf, cursor)
			}
		}
	}
}
