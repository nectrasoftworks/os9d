package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"os9host/proto"
)

// Thin persistent client for Mac OS 9's native shell (OP_SHELL_EXEC / OP_SHELL_COMPLETE).
// Performs ZERO command parsing or path handling on the host side — all shell
// logic runs directly inside os9d on Mac OS 9.

func openShellSession(addr, target string) (net.Conn, uint32, string, string, error) {
	conn, err := dialCtl(addr)
	if err != nil {
		return nil, 0, "", "", err
	}
	id, name, remoteAddr, err := selectMacOnConn(conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, 0, "", "", err
	}
	if _, err := request(conn, proto.OpSession, 0, nil); err != nil {
		_ = conn.Close()
		return nil, 0, "", "", err
	}
	return conn, id, name, remoteAddr, nil
}

func sendShellLine(conn net.Conn, scratch []byte, line string, timeoutS uint16) (int32, string, error) {
	pl := make([]byte, 4+len(line))
	binary.BigEndian.PutUint16(pl[0:2], timeoutS)
	binary.BigEndian.PutUint16(pl[2:4], uint16(len(line)))
	copy(pl[4:], line)

	_ = conn.SetDeadline(time.Now().Add(time.Duration(timeoutS+15) * time.Second))
	if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpShellExec, Seq: 1, Payload: pl}); err != nil {
		return -1, "", err
	}

	var exitCode int32
	cwd := ""
	for {
		fr, err := proto.ReadFrameInto(conn, scratch)
		if err != nil {
			return -1, "", err
		}
		if (fr.Flags & proto.FlagErr) != 0 {
			return -1, "", proto.ParseError(fr.Payload)
		}
		if (fr.Flags & proto.FlagEOF) != 0 {
			if len(fr.Payload) >= 5 {
				exitCode = int32(binary.BigEndian.Uint32(fr.Payload[0:4]))
				clen := int(fr.Payload[4])
				if 5+clen <= len(fr.Payload) {
					cwd = string(fr.Payload[5 : 5+clen])
				}
			}
			_ = conn.SetDeadline(time.Time{})
			return exitCode, cwd, nil
		}
		if len(fr.Payload) >= 1 {
			stream := fr.Payload[0]
			data := fr.Payload[1:]
			if stream == proto.ShellStderr {
				_, _ = os.Stderr.Write(data)
			} else {
				_, _ = os.Stdout.Write(data)
			}
		}
	}
}

func requestComplete(conn net.Conn, scratch []byte, line string) (int, []string) {
	if len(line) > 255 {
		return 0, nil
	}
	pl := make([]byte, 2+len(line))
	binary.BigEndian.PutUint16(pl[0:2], uint16(len(line)))
	copy(pl[2:], line)

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpShellComplete, Seq: 1, Payload: pl}); err != nil {
		return 0, nil
	}
	fr, err := proto.ReadFrameInto(conn, scratch)
	_ = conn.SetDeadline(time.Time{})
	if err != nil || (fr.Flags&proto.FlagErr) != 0 || len(fr.Payload) < 1 {
		return 0, nil
	}
	rlen := int(fr.Payload[0])
	raw := strings.TrimRight(string(fr.Payload[1:]), "\n")
	if raw == "" {
		return rlen, nil
	}
	return rlen, strings.Split(raw, "\n")
}

func runShell(addr, target string, rest []string) {
	fs := flag.NewFlagSet("shell", flag.ExitOnError)
	cmdStr := fs.String("c", "", "run a single command line on the Mac OS 9 shell and exit")
	timeout := fs.Int("timeout", 60, "command timeout in seconds")
	_ = fs.Parse(rest)

	conn, macID, macName, macAddr, err := openShellSession(addr, target)
	if err != nil {
		fatal(err)
	}
	defer conn.Close()

	scratch := make([]byte, proto.HdrSize+proto.MaxPayload)

	if *cmdStr != "" {
		rc, _, err := sendShellLine(conn, scratch, *cmdStr, uint16(*timeout))
		if err != nil {
			fatal(err)
		}
		os.Exit(int(rc))
	}

	// Fetch initial cwd prompt from Mac OS 9 (empty line query).
	_, cwd, err := sendShellLine(conn, scratch, "", uint16(*timeout))
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		cwd = "os9:"
	}

	tty := isTerminal(os.Stdin)
	if !tty {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 4096), 64*1024)
		for scanner.Scan() {
			line := scanner.Text()
			trimmed := strings.TrimSpace(line)
			if trimmed == "exit" {
				_, _, _ = sendShellLine(conn, scratch, "exit", uint16(*timeout))
				return
			}
			_, newCwd, err := sendShellLine(conn, scratch, line, uint16(*timeout))
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				continue
			}
			if newCwd != "" {
				cwd = newCwd
			}
		}
		return
	}

	le := &lineEditor{
		isTTY: true,
		onTab: func(line string) (int, []string) {
			return requestComplete(conn, scratch, line)
		},
	}

	if macName != "" {
		fmt.Printf("Connected to Mac #%d %q (%s) shell (type 'help' for commands, 'exit' to disconnect)\n", macID, macName, macAddr)
	} else {
		fmt.Printf("Connected to Mac #%d (%s) shell (type 'help' for commands, 'exit' to disconnect)\n", macID, macAddr)
	}
	for {
		prompt := cwd + "> "
		line, err := le.readLine(prompt)
		if err == io.EOF {
			return
		}
		if err != nil {
			fatal(err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if trimmed == "exit" {
			_, _, _ = sendShellLine(conn, scratch, "exit", uint16(*timeout))
			return
		}
		_, newCwd, err := sendShellLine(conn, scratch, line, uint16(*timeout))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			// Re-open session transparently if the local bridge dropped
			if nc, _, _, _, derr := openShellSession(addr, target); derr == nil {
				_ = conn.Close()
				conn = nc
			}
			continue
		}
		if newCwd != "" {
			cwd = newCwd
		}
	}
}
