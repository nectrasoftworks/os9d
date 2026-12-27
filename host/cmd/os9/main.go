package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"os9host/proto"
)

func dialCtl(addr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

func selectMacOnConn(conn net.Conn, target string) (uint32, string, string, error) {
	var pl []byte
	if target != "" {
		var err error
		pl, err = proto.PackPStr(target)
		if err != nil {
			return 0, "", "", err
		}
	}
	resp, err := request(conn, proto.OpSelectMac, 0, pl)
	if err != nil {
		return 0, "", "", err
	}
	return proto.UnpackSelectMacResp(resp.Payload)
}

func dialTarget(addr, target string) (net.Conn, error) {
	conn, err := dialCtl(addr)
	if err != nil {
		return nil, err
	}
	if target != "" {
		if _, _, _, err := selectMacOnConn(conn, target); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func listMacs(addr string) ([]proto.MacInfo, error) {
	conn, err := dialCtl(addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	resp, err := request(conn, proto.OpListMacs, 0, nil)
	if err != nil {
		return nil, err
	}
	return proto.UnpackMacList(resp.Payload)
}

func setMacName(addr, target, alias string) (uint32, error) {
	conn, err := dialCtl(addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	pt, err := proto.PackPStr(target)
	if err != nil {
		return 0, err
	}
	pn, err := proto.PackPStr(alias)
	if err != nil {
		return 0, err
	}
	resp, err := request(conn, proto.OpNameMac, 0, append(pt, pn...))
	if err != nil {
		return 0, err
	}
	if len(resp.Payload) < 4 {
		return 0, fmt.Errorf("short name reply")
	}
	return binary.BigEndian.Uint32(resp.Payload[0:4]), nil
}

func request(conn net.Conn, op uint8, flags uint8, payload []byte) (proto.Frame, error) {
	if err := proto.WriteFrame(conn, proto.Frame{Op: op, Flags: flags, Seq: 1, Payload: payload}); err != nil {
		return proto.Frame{}, err
	}
	resp, err := proto.ReadFrame(conn)
	if err != nil {
		return proto.Frame{}, err
	}
	if (resp.Flags & proto.FlagErr) != 0 {
		return proto.Frame{}, proto.ParseError(resp.Payload)
	}
	return resp, nil
}

func parsePSN(s string) (uint32, uint32, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid PSN %q (expected hi:lo hex)", s)
	}
	hi, err := strconv.ParseUint(parts[0], 16, 32)
	if err != nil {
		return 0, 0, err
	}
	lo, err := strconv.ParseUint(parts[1], 16, 32)
	if err != nil {
		return 0, 0, err
	}
	return uint32(hi), uint32(lo), nil
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage: os9 [-addr 127.0.0.1:9091] [-mac <id|name|addr>] <command> [args...]

commands:
  macs
  name <target> <alias>
  shell [-c cmd] [-timeout 60]
  ping
  info
  bench [-n 50]
  ls [path]
  stat <path>
  get [-rsrc] [-nochecksum] <remote> <local>
  put [-rsrc] [-nochecksum] [-type TEXT] [-creator ttxt] <local> <remote>
  mkdir <path>
  rm <path>
  mv <src> <dst>
  ps
  launch [-bg] <path>
  quit <hi:lo | 4-char-sig>
  kill <hi:lo>
  select <hi:lo | 4-char-sig | app-name>
  forcequit <hi:lo | 4-char-sig | app-name>
  exec [-timeout 60] <command>
  move <x> <y>
  click [-double] [-mods cmd,shift,opt,ctrl] <x> <y>
  key [-mods cmd,shift,opt,ctrl] <name | char | 0xVK>
  type <text>
  shot [-rect x,y,w,h] [-app name|sig|hi:lo] <out.png>
  update <os9d.bin> [remote_folder]
  reboot
  shutdown
`)
	os.Exit(2)
}

func parseMods(s string) (uint8, error) {
	if s == "" {
		return 0, nil
	}
	var m uint8
	for _, part := range strings.Split(s, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "":
		case "cmd", "command", "meta":
			m |= proto.ModCmd
		case "shift":
			m |= proto.ModShift
		case "opt", "option", "alt":
			m |= proto.ModOpt
		case "ctrl", "control":
			m |= proto.ModCtrl
		default:
			return 0, fmt.Errorf("unknown modifier %q", part)
		}
	}
	return m, nil
}

func resolveKey(spec string) (uint8, uint8, error) {
	lower := strings.ToLower(spec)
	switch lower {
	case "return", "enter":
		return 0x24, 0x0D, nil
	case "tab":
		return 0x30, 0x09, nil
	case "space":
		return 0x31, 0x20, nil
	case "delete", "backspace":
		return 0x33, 0x08, nil
	case "esc", "escape":
		return 0x35, 0x1B, nil
	case "left":
		return 0x7B, 0x1C, nil
	case "right":
		return 0x7C, 0x1D, nil
	case "down":
		return 0x7D, 0x1F, nil
	case "up":
		return 0x7E, 0x1E, nil
	}
	if strings.HasPrefix(lower, "0x") {
		v, err := strconv.ParseUint(lower[2:], 16, 8)
		if err != nil {
			return 0, 0, err
		}
		return uint8(v), 0, nil
	}
	if len(spec) == 1 {
		return 0, spec[0], nil
	}
	return 0, 0, fmt.Errorf("unknown key %q", spec)
}

func putBytes(addr, target, remote string, data []byte, ftype, fcreat string, flags uint8) error {
	conn, err := dialTarget(addr, target)
	if err != nil {
		return err
	}
	defer conn.Close()

	ppath, err := proto.PackPStr(remote)
	if err != nil {
		return err
	}
	hdr := make([]byte, 12+len(ppath))
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(data)))
	tc := proto.PackFourCC(ftype)
	cc := proto.PackFourCC(fcreat)
	copy(hdr[4:8], tc[:])
	copy(hdr[8:12], cc[:])
	copy(hdr[12:], ppath)

	if _, err := request(conn, proto.OpPutBegin, flags|proto.FlagChecksum, hdr); err != nil {
		return err
	}

	adler := uint32(1)
	if len(data) == 0 {
		if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpPutData, Flags: proto.FlagEOF, Seq: 1}); err != nil {
			return err
		}
	} else {
		for off := 0; off < len(data); off += proto.MaxPayload {
			end := off + proto.MaxPayload
			var dflags uint8
			if end >= len(data) {
				end = len(data)
				dflags = proto.FlagEOF
			}
			chunk := data[off:end]
			adler = proto.Adler32Update(adler, chunk)
			if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpPutData, Flags: dflags, Seq: 1, Payload: chunk}); err != nil {
				return err
			}
		}
	}

	resp, err := proto.ReadFrame(conn)
	if err != nil {
		return err
	}
	if (resp.Flags & proto.FlagErr) != 0 {
		return proto.ParseError(resp.Payload)
	}
	written := binary.BigEndian.Uint32(resp.Payload[0:4])
	if written != uint32(len(data)) {
		return fmt.Errorf("size mismatch: local=%d remote=%d", len(data), written)
	}
	if len(resp.Payload) >= 8 {
		remoteAdler := binary.BigEndian.Uint32(resp.Payload[4:8])
		if remoteAdler != adler {
			return fmt.Errorf("checksum mismatch: local=0x%08X remote=0x%08X", adler, remoteAdler)
		}
	}
	return nil
}

func main() {
	addr := flag.String("addr", "127.0.0.1:9091", "os9d control address")
	macTarget := flag.String("mac", os.Getenv("OS9_MAC"), "target Mac (id, name, or addr; defaults to OS9_MAC)")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		usage()
	}
	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "macs", "list":
		macs, err := listMacs(*addr)
		if err != nil {
			fatal(err)
		}
		if len(macs) == 0 {
			fmt.Println("no Macs connected")
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tADDR\tMACHINE\tOS\tRAM\tCONNECTED")
		for _, m := range macs {
			name := m.Name
			if name == "" {
				name = "-"
			}
			mach := m.Machine
			if mach == "" {
				mach = "-"
			}
			osStr := "-"
			if m.OSVer != 0 {
				osStr = fmt.Sprintf("0x%04X", m.OSVer)
			}
			ramStr := "-"
			if m.RAMTotal != 0 {
				ramStr = fmt.Sprintf("%d MB", m.RAMTotal/(1024*1024))
			}
			age := time.Since(time.Unix(m.ConnectedUnix, 0)).Truncate(time.Second)
			if age < 0 {
				age = 0
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
				m.ID, name, m.RemoteAddr, mach, osStr, ramStr, age)
		}
		_ = tw.Flush()
		return

	case "name":
		var target, alias string
		if len(rest) >= 2 {
			target = rest[0]
			alias = rest[1]
		} else if len(rest) == 1 && *macTarget != "" {
			target = *macTarget
			alias = rest[0]
		} else {
			usage()
		}
		id, err := setMacName(*addr, target, alias)
		if err != nil {
			fatal(err)
		}
		if strings.TrimSpace(alias) == "" {
			fmt.Printf("Mac #%d alias cleared\n", id)
		} else {
			fmt.Printf("Mac #%d named %q\n", id, strings.TrimSpace(alias))
		}
		return

	case "shell":
		runShell(*addr, *macTarget, rest)
		return

	case "update":
		if len(rest) < 1 {
			usage()
		}
		selConn, err := dialCtl(*addr)
		if err != nil {
			fatal(err)
		}
		targetID, targetName, targetAddr, err := selectMacOnConn(selConn, *macTarget)
		_ = selConn.Close()
		if err != nil {
			fatal(err)
		}
		pinTarget := fmt.Sprintf("%d", targetID)
		targetHost, _, _ := net.SplitHostPort(targetAddr)
		targetIP := net.ParseIP(targetHost)
		matchByHost := targetHost != "" && (targetIP == nil || (!targetIP.IsLoopback() && !targetIP.IsUnspecified()))

		binPath := rest[0]
		folder := "untitled:os9d:"
		if len(rest) >= 2 {
			folder = rest[1]
			if !strings.HasSuffix(folder, ":") {
				folder += ":"
			}
		}
		mb, err := os.ReadFile(binPath)
		if err != nil {
			fatal(err)
		}
		if len(mb) < 128 {
			fatal(fmt.Errorf("invalid MacBinary file (%d bytes)", len(mb)))
		}
		ftype := string(mb[65:69])
		fcreat := string(mb[69:73])
		dlen := int(binary.BigEndian.Uint32(mb[83:87]))
		rlen := int(binary.BigEndian.Uint32(mb[87:91]))
		if dlen < 1024 || rlen < 64 {
			fatal(fmt.Errorf("unexpected MacBinary fork sizes: data=%d rsrc=%d", dlen, rlen))
		}
		roff := 128 + ((dlen+127)/128)*128
		if roff+rlen > len(mb) {
			fatal(fmt.Errorf("truncated MacBinary file"))
		}
		dataFork := mb[128 : 128+dlen]
		rsrcFork := mb[roff : roff+rlen]

		tmpRemote := folder + "os9d.new"
		t0 := time.Now()
		if err := putBytes(*addr, pinTarget, tmpRemote, dataFork, ftype, fcreat, 0); err != nil {
			fatal(fmt.Errorf("upload data fork: %w", err))
		}
		if err := putBytes(*addr, pinTarget, tmpRemote, rsrcFork, ftype, fcreat, proto.FlagRsrc); err != nil {
			fatal(fmt.Errorf("upload rsrc fork: %w", err))
		}

		c, err := dialTarget(*addr, pinTarget)
		if err != nil {
			fatal(err)
		}
		pl, err := proto.PackPStr("os9d.new")
		if err != nil {
			_ = c.Close()
			fatal(err)
		}
		if _, err := request(c, proto.OpSelfUpdate, 0, pl); err != nil {
			_ = c.Close()
			fatal(fmt.Errorf("self-update trigger: %w", err))
		}
		_ = c.Close()
		fmt.Printf("uploaded %d+%d bytes to Mac #%d, relaunching...\n", dlen, rlen, targetID)

		// Wait for old daemon to exit and new daemon to reconnect
		time.Sleep(1500 * time.Millisecond)
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			macs, lerr := listMacs(*addr)
			if lerr == nil {
				for _, m := range macs {
					if m.ID <= targetID {
						continue
					}
					if matchByHost {
						h, _, _ := net.SplitHostPort(m.RemoteAddr)
						if h != targetHost {
							continue
						}
					}
					newTarget := fmt.Sprintf("%d", m.ID)
					pc, err := dialTarget(*addr, newTarget)
					if err == nil {
						_, perr := request(pc, proto.OpPing, 0, []byte("up"))
						_ = pc.Close()
						if perr == nil {
							if targetName != "" {
								_, _ = setMacName(*addr, newTarget, targetName)
							}
							fmt.Printf("update complete in %.2fs (Mac #%d)\n", time.Since(t0).Seconds(), m.ID)
							return
						}
					}
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		fatal(fmt.Errorf("timed out waiting for new os9d to reconnect"))
		return
	}

	conn, err := dialTarget(*addr, *macTarget)
	if err != nil {
		fatal(err)
	}
	defer conn.Close()

	switch cmd {
	case "ping":
		t0 := time.Now()
		resp, err := request(conn, proto.OpPing, 0, []byte("os9ping"))
		if err != nil {
			fatal(err)
		}
		fmt.Printf("pong (%d bytes) in %.2f ms\n", len(resp.Payload), float64(time.Since(t0).Microseconds())/1000.0)

	case "bench":
		fs := flag.NewFlagSet("bench", flag.ExitOnError)
		n := fs.Int("n", 50, "number of PING round-trips")
		_ = fs.Parse(rest)
		if *n < 1 {
			*n = 1
		}
		durs := make([]float64, 0, *n)
		var sum float64
		payload := []byte("os9bench")
		_ = conn.Close()
		for i := 0; i < *n; i++ {
			c, err := dialTarget(*addr, *macTarget)
			if err != nil {
				fatal(err)
			}
			t0 := time.Now()
			if _, err := request(c, proto.OpPing, 0, payload); err != nil {
				_ = c.Close()
				fatal(err)
			}
			ms := float64(time.Since(t0).Microseconds()) / 1000.0
			_ = c.Close()
			durs = append(durs, ms)
			sum += ms
		}
		sort.Float64s(durs)
		p99 := durs[int(float64(len(durs)-1)*0.99)]
		fmt.Printf("ping x%d: min=%.2fms avg=%.2fms p50=%.2fms p99=%.2fms max=%.2fms\n",
			*n, durs[0], sum/float64(*n), durs[len(durs)/2], p99, durs[len(durs)-1])

	case "info":
		resp, err := request(conn, proto.OpInfo, 0, nil)
		if err != nil {
			fatal(err)
		}
		p := resp.Payload
		if len(p) < 25 {
			fatal(fmt.Errorf("short info reply (%d bytes)", len(p)))
		}
		ver := binary.BigEndian.Uint32(p[0:4])
		sysVer := binary.BigEndian.Uint32(p[4:8])
		ramFree := binary.BigEndian.Uint32(p[8:12])
		ramTotal := binary.BigEndian.Uint32(p[12:16])
		uptimeS := binary.BigEndian.Uint32(p[16:20])
		maxPay := binary.BigEndian.Uint16(p[20:22])
		mach, _, err := proto.UnpackPStr(p, 24)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("machine:   %s\n", mach)
		fmt.Printf("os_ver:    0x%04X\n", sysVer)
		fmt.Printf("proto:     v%d (max payload %d)\n", ver, maxPay)
		fmt.Printf("ram_free:  %d KB / %d MB\n", ramFree/1024, ramTotal/(1024*1024))
		fmt.Printf("uptime:    %d s\n", uptimeS)

	case "ls":
		path := ""
		if len(rest) > 0 {
			path = rest[0]
		}
		pl, err := proto.PackPStr(path)
		if err != nil {
			fatal(err)
		}
		if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpLs, Seq: 1, Payload: pl}); err != nil {
			fatal(err)
		}
		scratch := make([]byte, proto.HdrSize+proto.MaxPayload)
		for {
			resp, err := proto.ReadFrameInto(conn, scratch)
			if err != nil {
				fatal(err)
			}
			if (resp.Flags & proto.FlagErr) != 0 {
				fatal(proto.ParseError(resp.Payload))
			}
			p := resp.Payload
			off := 0
			for off < len(p) {
				isDir := p[off]
				dlen := binary.BigEndian.Uint32(p[off+1 : off+5])
				rlen := binary.BigEndian.Uint32(p[off+5 : off+9])
				ftype := proto.UnpackFourCC(p[off+9 : off+13])
				fcreat := proto.UnpackFourCC(p[off+13 : off+17])
				name, nextOff, err := proto.UnpackPStr(p, off+17)
				if err != nil {
					fatal(err)
				}
				off = nextOff
				kind := "F"
				if isDir != 0 {
					kind = "D"
				}
				fmt.Printf("%s  %10d  %8d  %s/%s  %s\n", kind, dlen, rlen, ftype, fcreat, name)
			}
			if (resp.Flags&proto.FlagEOF) != 0 || (resp.Flags&proto.FlagMore) == 0 {
				break
			}
		}

	case "stat":
		if len(rest) < 1 {
			usage()
		}
		pl, err := proto.PackPStr(rest[0])
		if err != nil {
			fatal(err)
		}
		resp, err := request(conn, proto.OpStat, 0, pl)
		if err != nil {
			fatal(err)
		}
		p := resp.Payload
		kind := "file"
		if p[0] != 0 {
			kind = "dir"
		}
		if p[1] != 0 {
			kind += " (locked)"
		}
		fmt.Printf("kind:     %s\n", kind)
		fmt.Printf("type:     %s / %s\n", proto.UnpackFourCC(p[20:24]), proto.UnpackFourCC(p[24:28]))
		fmt.Printf("data:     %d bytes\n", binary.BigEndian.Uint32(p[4:8]))
		fmt.Printf("rsrc:     %d bytes\n", binary.BigEndian.Uint32(p[8:12]))
		fmt.Printf("ctime:    %d\n", binary.BigEndian.Uint32(p[12:16]))
		fmt.Printf("mtime:    %d\n", binary.BigEndian.Uint32(p[16:20]))

	case "get":
		fs := flag.NewFlagSet("get", flag.ExitOnError)
		rsrc := fs.Bool("rsrc", false, "read resource fork")
		nocsum := fs.Bool("nochecksum", false, "disable Adler-32 integrity check")
		_ = fs.Parse(rest)
		if fs.NArg() < 2 {
			usage()
		}
		var flags uint8
		if *rsrc {
			flags |= proto.FlagRsrc
		}
		if !*nocsum {
			flags |= proto.FlagChecksum
		}
		pl, err := proto.PackPStr(fs.Arg(0))
		if err != nil {
			fatal(err)
		}
		t0 := time.Now()
		if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpGet, Flags: flags, Seq: 1, Payload: pl}); err != nil {
			fatal(err)
		}
		f, err := os.Create(fs.Arg(1))
		if err != nil {
			fatal(err)
		}
		defer f.Close()
		scratch := make([]byte, proto.HdrSize+proto.MaxPayload)
		var total int64
		adler := uint32(1)
		for {
			resp, err := proto.ReadFrameInto(conn, scratch)
			if err != nil {
				fatal(err)
			}
			if (resp.Flags & proto.FlagErr) != 0 {
				fatal(proto.ParseError(resp.Payload))
			}
			if (resp.Flags&proto.FlagChecksum) != 0 && (resp.Flags&proto.FlagEOF) != 0 && len(resp.Payload) == 4 {
				remoteAdler := binary.BigEndian.Uint32(resp.Payload)
				if remoteAdler != adler {
					fatal(fmt.Errorf("checksum mismatch: local=0x%08X remote=0x%08X", adler, remoteAdler))
				}
				break
			}
			if len(resp.Payload) > 0 {
				if !*nocsum {
					adler = proto.Adler32Update(adler, resp.Payload)
				}
				n, err := f.Write(resp.Payload)
				if err != nil {
					fatal(err)
				}
				total += int64(n)
			}
			if (resp.Flags&proto.FlagEOF) != 0 || (resp.Flags&proto.FlagMore) == 0 {
				break
			}
		}
		dt := time.Since(t0).Seconds()
		mbps := 0.0
		if dt > 0 {
			mbps = float64(total) / (1024.0 * 1024.0) / dt
		}
		fmt.Printf("downloaded %d bytes in %.2fs (%.2f MB/s) -> %s\n", total, dt, mbps, fs.Arg(1))

	case "put":
		fs := flag.NewFlagSet("put", flag.ExitOnError)
		rsrc := fs.Bool("rsrc", false, "write resource fork")
		nocsum := fs.Bool("nochecksum", false, "disable Adler-32 integrity check")
		ftype := fs.String("type", "TEXT", "4-char Mac file type")
		fcreat := fs.String("creator", "ttxt", "4-char Mac creator")
		_ = fs.Parse(rest)
		if fs.NArg() < 2 {
			usage()
		}
		var flags uint8
		if *rsrc {
			flags |= proto.FlagRsrc
		}
		if !*nocsum {
			flags |= proto.FlagChecksum
		}
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			fatal(err)
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			fatal(err)
		}
		ppath, err := proto.PackPStr(fs.Arg(1))
		if err != nil {
			fatal(err)
		}
		hdr := make([]byte, 12+len(ppath))
		binary.BigEndian.PutUint32(hdr[0:4], uint32(st.Size()))
		tc := proto.PackFourCC(*ftype)
		cc := proto.PackFourCC(*fcreat)
		copy(hdr[4:8], tc[:])
		copy(hdr[8:12], cc[:])
		copy(hdr[12:], ppath)

		t0 := time.Now()
		if _, err := request(conn, proto.OpPutBegin, flags, hdr); err != nil {
			fatal(err)
		}

		// Zero-copy upload: read directly into frameBuf[HdrSize:], write header in place.
		frameBuf := make([]byte, proto.HdrSize+proto.MaxPayload)
		var sent int64
		size := st.Size()
		adler := uint32(1)
		for {
			n, rerr := f.Read(frameBuf[proto.HdrSize:])
			if n > 0 {
				sent += int64(n)
				if !*nocsum {
					adler = proto.Adler32Update(adler, frameBuf[proto.HdrSize:proto.HdrSize+n])
				}
				var dflags uint8
				if sent >= size || rerr == io.EOF {
					dflags = proto.FlagEOF
				}
				binary.BigEndian.PutUint32(frameBuf[0:4], uint32(n))
				frameBuf[4] = proto.OpPutData
				frameBuf[5] = dflags
				binary.BigEndian.PutUint16(frameBuf[6:8], 1)
				if _, err := conn.Write(frameBuf[:proto.HdrSize+n]); err != nil {
					fatal(err)
				}
				if (dflags & proto.FlagEOF) != 0 {
					break
				}
			}
			if rerr == io.EOF {
				if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpPutData, Flags: proto.FlagEOF, Seq: 1}); err != nil {
					fatal(err)
				}
				break
			}
			if rerr != nil {
				fatal(rerr)
			}
		}

		resp, err := proto.ReadFrame(conn)
		if err != nil {
			fatal(err)
		}
		if (resp.Flags & proto.FlagErr) != 0 {
			fatal(proto.ParseError(resp.Payload))
		}
		written := binary.BigEndian.Uint32(resp.Payload[0:4])
		if !*nocsum && len(resp.Payload) >= 8 {
			remoteAdler := binary.BigEndian.Uint32(resp.Payload[4:8])
			if remoteAdler != adler {
				fatal(fmt.Errorf("checksum mismatch: local=0x%08X remote=0x%08X", adler, remoteAdler))
			}
		}
		dt := time.Since(t0).Seconds()
		mbps := 0.0
		if dt > 0 {
			mbps = float64(written) / (1024.0 * 1024.0) / dt
		}
		fmt.Printf("uploaded %d bytes in %.2fs (%.2f MB/s) -> %s\n", written, dt, mbps, fs.Arg(1))

	case "mkdir":
		if len(rest) < 1 {
			usage()
		}
		pl, err := proto.PackPStr(rest[0])
		if err != nil {
			fatal(err)
		}
		if _, err := request(conn, proto.OpMkdir, 0, pl); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "rm":
		if len(rest) < 1 {
			usage()
		}
		pl, err := proto.PackPStr(rest[0])
		if err != nil {
			fatal(err)
		}
		if _, err := request(conn, proto.OpRm, 0, pl); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "mv":
		if len(rest) < 2 {
			usage()
		}
		src, err := proto.PackPStr(rest[0])
		if err != nil {
			fatal(err)
		}
		dst, err := proto.PackPStr(rest[1])
		if err != nil {
			fatal(err)
		}
		if _, err := request(conn, proto.OpMv, 0, append(src, dst...)); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "ps":
		resp, err := request(conn, proto.OpPs, 0, nil)
		if err != nil {
			fatal(err)
		}
		p := resp.Payload
		count := int(binary.BigEndian.Uint16(p[0:2]))
		off := 2
		for i := 0; i < count; i++ {
			hi := binary.BigEndian.Uint32(p[off : off+4])
			lo := binary.BigEndian.Uint32(p[off+4 : off+8])
			sig := proto.UnpackFourCC(p[off+8 : off+12])
			ptype := proto.UnpackFourCC(p[off+12 : off+16])
			size := binary.BigEndian.Uint32(p[off+16 : off+20])
			free := binary.BigEndian.Uint32(p[off+20 : off+24])
			name, nextOff, err := proto.UnpackPStr(p, off+24)
			if err != nil {
				fatal(err)
			}
			off = nextOff
			fmt.Printf("%08X:%08X  %s/%s  %6dK (%5dK free)  %s\n", hi, lo, sig, ptype, size/1024, free/1024, name)
		}

	case "launch":
		fs := flag.NewFlagSet("launch", flag.ExitOnError)
		bg := fs.Bool("bg", false, "launch in background")
		_ = fs.Parse(rest)
		if fs.NArg() < 1 {
			usage()
		}
		var lflags uint8
		if *bg {
			lflags = 0x01
		}
		ppath, err := proto.PackPStr(fs.Arg(0))
		if err != nil {
			fatal(err)
		}
		resp, err := request(conn, proto.OpLaunch, 0, append([]byte{lflags}, ppath...))
		if err != nil {
			fatal(err)
		}
		hi := binary.BigEndian.Uint32(resp.Payload[0:4])
		lo := binary.BigEndian.Uint32(resp.Payload[4:8])
		fmt.Printf("launched %08X:%08X\n", hi, lo)

	case "quit":
		if len(rest) < 1 {
			usage()
		}
		var pl []byte
		if strings.Contains(rest[0], ":") {
			hi, lo, err := parsePSN(rest[0])
			if err != nil {
				fatal(err)
			}
			pl = make([]byte, 8)
			binary.BigEndian.PutUint32(pl[0:4], hi)
			binary.BigEndian.PutUint32(pl[4:8], lo)
		} else {
			sig := proto.PackFourCC(rest[0])
			pl = make([]byte, 12)
			copy(pl[8:12], sig[:])
		}
		if _, err := request(conn, proto.OpQuit, 0, pl); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "kill":
		if len(rest) < 1 {
			usage()
		}
		hi, lo, err := parsePSN(rest[0])
		if err != nil {
			fatal(err)
		}
		pl := make([]byte, 8)
		binary.BigEndian.PutUint32(pl[0:4], hi)
		binary.BigEndian.PutUint32(pl[4:8], lo)
		if _, err := request(conn, proto.OpKill, 0, pl); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "select", "forcequit":
		if len(rest) < 1 {
			usage()
		}
		target := rest[0]
		var pl []byte
		if strings.Contains(target, ":") {
			hi, lo, err := parsePSN(target)
			if err != nil {
				fatal(err)
			}
			pl = make([]byte, 8)
			binary.BigEndian.PutUint32(pl[0:4], hi)
			binary.BigEndian.PutUint32(pl[4:8], lo)
		} else if len(target) == 4 {
			sig := proto.PackFourCC(target)
			pl = make([]byte, 12)
			copy(pl[8:12], sig[:])
		} else {
			pname, err := proto.PackPStr(target)
			if err != nil {
				fatal(err)
			}
			pl = make([]byte, 12+len(pname))
			copy(pl[12:], pname)
		}
		if cmd == "forcequit" {
			if _, err := request(conn, proto.OpForceQuit, 0, pl); err != nil {
				fatal(err)
			}
			fmt.Println("forcequit sent")
		} else {
			resp, err := request(conn, proto.OpSelect, 0, pl)
			if err != nil {
				fatal(err)
			}
			hi := binary.BigEndian.Uint32(resp.Payload[0:4])
			lo := binary.BigEndian.Uint32(resp.Payload[4:8])
			fmt.Printf("selected %08X:%08X\n", hi, lo)
		}

	case "exec":
		fs := flag.NewFlagSet("exec", flag.ExitOnError)
		timeout := fs.Int("timeout", 60, "timeout in seconds")
		_ = fs.Parse(rest)
		if fs.NArg() < 1 {
			usage()
		}
		cmdStr := fs.Arg(0)
		pl := make([]byte, 4+len(cmdStr))
		binary.BigEndian.PutUint16(pl[0:2], uint16(*timeout))
		binary.BigEndian.PutUint16(pl[2:4], uint16(len(cmdStr)))
		copy(pl[4:], cmdStr)

		_ = conn.SetDeadline(time.Now().Add(time.Duration(*timeout+10) * time.Second))
		resp, err := request(conn, proto.OpExec, 0, pl)
		if err != nil {
			fatal(err)
		}
		status := int32(binary.BigEndian.Uint32(resp.Payload[0:4]))
		outLen := binary.BigEndian.Uint32(resp.Payload[4:8])
		errLen := binary.BigEndian.Uint32(resp.Payload[8:12])
		stdout := string(resp.Payload[12 : 12+outLen])
		stderr := string(resp.Payload[12+outLen : 12+outLen+errLen])
		if stdout != "" {
			fmt.Print(stdout)
			if !strings.HasSuffix(stdout, "\n") {
				fmt.Println()
			}
		}
		if stderr != "" {
			fmt.Fprint(os.Stderr, stderr)
			if !strings.HasSuffix(stderr, "\n") {
				fmt.Fprintln(os.Stderr)
			}
		}
		os.Exit(int(status))

	case "move":
		if len(rest) < 2 {
			usage()
		}
		x, err := strconv.Atoi(rest[0])
		if err != nil {
			fatal(err)
		}
		y, err := strconv.Atoi(rest[1])
		if err != nil {
			fatal(err)
		}
		var pl [4]byte
		binary.BigEndian.PutUint16(pl[0:2], uint16(int16(x)))
		binary.BigEndian.PutUint16(pl[2:4], uint16(int16(y)))
		if _, err := request(conn, proto.OpMove, 0, pl[:]); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "click":
		fs := flag.NewFlagSet("click", flag.ExitOnError)
		dbl := fs.Bool("double", false, "double click")
		modsStr := fs.String("mods", "", "comma-separated modifiers: cmd,shift,opt,ctrl")
		_ = fs.Parse(rest)
		if fs.NArg() < 2 {
			usage()
		}
		x, err := strconv.Atoi(fs.Arg(0))
		if err != nil {
			fatal(err)
		}
		y, err := strconv.Atoi(fs.Arg(1))
		if err != nil {
			fatal(err)
		}
		mods, err := parseMods(*modsStr)
		if err != nil {
			fatal(err)
		}
		count := uint8(1)
		if *dbl {
			count = 2
		}
		var pl [6]byte
		binary.BigEndian.PutUint16(pl[0:2], uint16(int16(x)))
		binary.BigEndian.PutUint16(pl[2:4], uint16(int16(y)))
		pl[4] = count
		pl[5] = mods
		if _, err := request(conn, proto.OpClick, 0, pl[:]); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "key":
		fs := flag.NewFlagSet("key", flag.ExitOnError)
		modsStr := fs.String("mods", "", "comma-separated modifiers: cmd,shift,opt,ctrl")
		_ = fs.Parse(rest)
		if fs.NArg() < 1 {
			usage()
		}
		mods, err := parseMods(*modsStr)
		if err != nil {
			fatal(err)
		}
		vk, ch, err := resolveKey(fs.Arg(0))
		if err != nil {
			fatal(err)
		}
		pl := [4]byte{vk, ch, mods, 0}
		if _, err := request(conn, proto.OpKey, 0, pl[:]); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "type":
		if len(rest) < 1 {
			usage()
		}
		text := strings.Join(rest, " ")
		if len(text) > 255 {
			fatal(fmt.Errorf("text too long (%d > 255 bytes)", len(text)))
		}
		pl := make([]byte, 2+len(text))
		binary.BigEndian.PutUint16(pl[0:2], uint16(len(text)))
		copy(pl[2:], text)
		if _, err := request(conn, proto.OpType, 0, pl); err != nil {
			fatal(err)
		}
		fmt.Println("ok")

	case "shot":
		fs := flag.NewFlagSet("shot", flag.ExitOnError)
		rectStr := fs.String("rect", "", "crop rectangle x,y,w,h")
		appStr := fs.String("app", "", "front window of scriptable app (name, 4-char sig, or hi:lo PSN)")
		_ = fs.Parse(rest)
		if fs.NArg() < 1 {
			usage()
		}
		var rx, ry, rw, rh uint16
		if *appStr != "" {
			var bpl []byte
			target := *appStr
			if strings.Contains(target, ":") {
				hi, lo, err := parsePSN(target)
				if err != nil {
					fatal(err)
				}
				bpl = make([]byte, 8)
				binary.BigEndian.PutUint32(bpl[0:4], hi)
				binary.BigEndian.PutUint32(bpl[4:8], lo)
			} else if len(target) == 4 {
				sig := proto.PackFourCC(target)
				bpl = make([]byte, 12)
				copy(bpl[8:12], sig[:])
			} else {
				pname, err := proto.PackPStr(target)
				if err != nil {
					fatal(err)
				}
				bpl = make([]byte, 12+len(pname))
				copy(bpl[12:], pname)
			}
			bresp, err := request(conn, proto.OpWinBounds, 0, bpl)
			if err != nil {
				fatal(fmt.Errorf("window bounds for %q failed (try -rect instead): %w", target, err))
			}
			_ = conn.Close()
			if len(bresp.Payload) < 8 {
				fatal(fmt.Errorf("short window bounds reply"))
			}
			x := int16(binary.BigEndian.Uint16(bresp.Payload[0:2]))
			y := int16(binary.BigEndian.Uint16(bresp.Payload[2:4]))
			bw := int16(binary.BigEndian.Uint16(bresp.Payload[4:6]))
			bh := int16(binary.BigEndian.Uint16(bresp.Payload[6:8]))
			// Include window titlebar (~20px above content bounds on Platinum) & clamp >= 0
			y -= 22
			bh += 24
			if x < 0 {
				bw += x
				x = 0
			}
			if y < 0 {
				bh += y
				y = 0
			}
			if bw <= 0 || bh <= 0 {
				fatal(fmt.Errorf("empty window bounds for %q", target))
			}
			rx, ry, rw, rh = uint16(x), uint16(y), uint16(bw), uint16(bh)
			// Brief settle so the newly selected window finishes repainting VRAM
			time.Sleep(150 * time.Millisecond)
			conn, err = dialTarget(*addr, *macTarget)
			if err != nil {
				fatal(err)
			}
			defer conn.Close()
		} else if *rectStr != "" {
			parts := strings.Split(*rectStr, ",")
			if len(parts) != 4 {
				fatal(fmt.Errorf("invalid -rect %q (expected x,y,w,h)", *rectStr))
			}
			vals := [4]int{}
			for i := 0; i < 4; i++ {
				v, err := strconv.Atoi(strings.TrimSpace(parts[i]))
				if err != nil {
					fatal(err)
				}
				vals[i] = v
			}
			rx, ry, rw, rh = uint16(vals[0]), uint16(vals[1]), uint16(vals[2]), uint16(vals[3])
		}
		var reqPl [8]byte
		binary.BigEndian.PutUint16(reqPl[0:2], rx)
		binary.BigEndian.PutUint16(reqPl[2:4], ry)
		binary.BigEndian.PutUint16(reqPl[4:6], rw)
		binary.BigEndian.PutUint16(reqPl[6:8], rh)

		t0 := time.Now()
		if err := proto.WriteFrame(conn, proto.Frame{Op: proto.OpScreenshot, Seq: 1, Payload: reqPl[:]}); err != nil {
			fatal(err)
		}
		hdrFrame, err := proto.ReadFrame(conn)
		if err != nil {
			fatal(err)
		}
		if (hdrFrame.Flags & proto.FlagErr) != 0 {
			fatal(proto.ParseError(hdrFrame.Payload))
		}
		hp := hdrFrame.Payload
		if len(hp) < 12 {
			fatal(fmt.Errorf("short screenshot header (%d bytes)", len(hp)))
		}
		w := int(binary.BigEndian.Uint16(hp[0:2]))
		h := int(binary.BigEndian.Uint16(hp[2:4]))
		rowBytes := int(binary.BigEndian.Uint16(hp[4:6]))
		bpp := int(binary.BigEndian.Uint16(hp[6:8]))
		clutCount := int(binary.BigEndian.Uint16(hp[10:12]))

		var palette [256]color.NRGBA
		for i := 0; i < clutCount && 12+(i+1)*6 <= len(hp); i++ {
			off := 12 + i*6
			palette[i] = color.NRGBA{
				R: uint8(binary.BigEndian.Uint16(hp[off+0:off+2]) >> 8),
				G: uint8(binary.BigEndian.Uint16(hp[off+2:off+4]) >> 8),
				B: uint8(binary.BigEndian.Uint16(hp[off+4:off+6]) >> 8),
				A: 255,
			}
		}

		raw := make([]byte, 0, rowBytes*h)
		scratch := make([]byte, proto.HdrSize+proto.MaxPayload)
		for (hdrFrame.Flags & proto.FlagEOF) == 0 {
			fr, err := proto.ReadFrameInto(conn, scratch)
			if err != nil {
				fatal(err)
			}
			if (fr.Flags & proto.FlagErr) != 0 {
				fatal(proto.ParseError(fr.Payload))
			}
			raw = append(raw, fr.Payload...)
			if (fr.Flags & proto.FlagEOF) != 0 {
				break
			}
		}

		img := image.NewNRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			row := raw[y*rowBytes:]
			for x := 0; x < w; x++ {
				var c color.NRGBA
				c.A = 255
				switch bpp {
				case 32:
					off := x * 4
					c.R = row[off+1]
					c.G = row[off+2]
					c.B = row[off+3]
				case 16:
					px := binary.BigEndian.Uint16(row[x*2 : x*2+2])
					r5 := (px >> 10) & 0x1F
					g5 := (px >> 5) & 0x1F
					b5 := px & 0x1F
					c.R = uint8((r5 << 3) | (r5 >> 2))
					c.G = uint8((g5 << 3) | (g5 >> 2))
					c.B = uint8((b5 << 3) | (b5 >> 2))
				case 8:
					c = palette[row[x]]
				case 4:
					b := row[x/2]
					if (x & 1) == 0 {
						c = palette[(b>>4)&0x0F]
					} else {
						c = palette[b&0x0F]
					}
				case 1:
					bit := (row[x/8] >> uint(7-(x&7))) & 1
					if bit == 0 {
						c = color.NRGBA{255, 255, 255, 255}
					} else {
						c = color.NRGBA{0, 0, 0, 255}
					}
				}
				img.SetNRGBA(x, y, c)
			}
		}

		outFile, err := os.Create(fs.Arg(0))
		if err != nil {
			fatal(err)
		}
		if err := png.Encode(outFile, img); err != nil {
			_ = outFile.Close()
			fatal(err)
		}
		_ = outFile.Close()
		fmt.Printf("captured %dx%d (%dbpp, %d bytes raw) in %.2fs -> %s\n",
			w, h, bpp, len(raw), time.Since(t0).Seconds(), fs.Arg(0))

	case "reboot":
		if _, err := request(conn, proto.OpReboot, 0, nil); err != nil {
			fatal(err)
		}
		fmt.Println("reboot requested")

	case "shutdown":
		if _, err := request(conn, proto.OpShutdown, 0, nil); err != nil {
			fatal(err)
		}
		fmt.Println("shutdown requested")

	default:
		usage()
	}
}
