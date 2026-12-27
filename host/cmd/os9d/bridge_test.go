package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"os9host/proto"
)

func TestBridgePingGetPutRoundTrip(t *testing.T) {
	b := &Bridge{}
	macHost, macPeer := net.Pipe()
	defer macPeer.Close()
	b.AddMac(macHost)

	stored := make(map[string][]byte)
	go func() {
		var putName string
		var putBuf bytes.Buffer
		for {
			f, err := proto.ReadFrame(macPeer)
			if err != nil {
				return
			}
			switch f.Op {
			case proto.OpPing:
				_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpPing, Flags: proto.FlagResp, Seq: f.Seq, Payload: f.Payload})
			case proto.OpPutBegin:
				name, _, err := proto.UnpackPStr(f.Payload, 12)
				if err != nil {
					return
				}
				putName = name
				putBuf.Reset()
				_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpPutBegin, Flags: proto.FlagResp, Seq: f.Seq})
			case proto.OpPutData:
				putBuf.Write(f.Payload)
				if (f.Flags & proto.FlagEOF) != 0 {
					cp := append([]byte(nil), putBuf.Bytes()...)
					stored[putName] = cp
					var out [8]byte
					binary.BigEndian.PutUint32(out[0:4], uint32(len(cp)))
					binary.BigEndian.PutUint32(out[4:8], proto.Adler32Update(1, cp))
					_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpPutData, Flags: proto.FlagResp | proto.FlagEOF | proto.FlagChecksum, Seq: f.Seq, Payload: out[:]})
				}
			case proto.OpPutAbort:
				putBuf.Reset()
				_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpPutAbort, Flags: proto.FlagResp, Seq: f.Seq})
			case proto.OpGet:
				name, _, err := proto.UnpackPStr(f.Payload, 0)
				if err != nil {
					return
				}
				data := stored[name]
				for off := 0; off < len(data); off += 10 {
					end := off + 10
					flags := uint8(proto.FlagResp | proto.FlagMore)
					if end >= len(data) {
						end = len(data)
						flags = proto.FlagResp | proto.FlagEOF
					}
					_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpGet, Flags: flags, Seq: f.Seq, Payload: data[off:end]})
				}
			}
		}
	}()

	call := func(frames ...proto.Frame) []proto.Frame {
		cli, srv := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			b.HandleCtl(srv)
		}()
		var resps []proto.Frame
		for _, fr := range frames {
			if err := proto.WriteFrame(cli, fr); err != nil {
				t.Fatalf("write: %v", err)
			}
			if fr.Op == proto.OpPutData && (fr.Flags&proto.FlagEOF) == 0 {
				continue
			}
			for {
				r, err := proto.ReadFrame(cli)
				if err != nil {
					t.Fatalf("read: %v", err)
				}
				resps = append(resps, r)
				if (r.Flags & proto.FlagErr) != 0 {
					break
				}
				if fr.Op == proto.OpGet && (r.Flags&proto.FlagMore) != 0 && (r.Flags&proto.FlagEOF) == 0 {
					continue
				}
				break
			}
		}
		_ = cli.Close()
		<-done
		return resps
	}

	// PING
	res := call(proto.Frame{Op: proto.OpPing, Seq: 1, Payload: []byte("abc")})
	if string(res[0].Payload) != "abc" {
		t.Fatalf("ping payload = %q", res[0].Payload)
	}

	// PUT (multi-chunk)
	blob := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	ppath, _ := proto.PackPStr("HD:test.txt")
	hdr := make([]byte, 12+len(ppath))
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(blob)))
	copy(hdr[4:8], "TEXT")
	copy(hdr[8:12], "ttxt")
	copy(hdr[12:], ppath)

	res = call(
		proto.Frame{Op: proto.OpPutBegin, Seq: 2, Payload: hdr},
		proto.Frame{Op: proto.OpPutData, Seq: 2, Payload: blob[:15]},
		proto.Frame{Op: proto.OpPutData, Flags: proto.FlagEOF, Seq: 2, Payload: blob[15:]},
	)
	if written := binary.BigEndian.Uint32(res[len(res)-1].Payload); written != uint32(len(blob)) {
		t.Fatalf("put written = %d, want %d", written, len(blob))
	}

	// GET (multi-chunk)
	res = call(proto.Frame{Op: proto.OpGet, Seq: 3, Payload: ppath})
	var got bytes.Buffer
	for _, r := range res {
		got.Write(r.Payload)
	}
	if !bytes.Equal(got.Bytes(), blob) {
		t.Fatalf("get = %q, want %q", got.Bytes(), blob)
	}
}

func TestBridgeSessionAndConcurrency(t *testing.T) {
	b := &Bridge{}
	macHost, macPeer := net.Pipe()
	defer macPeer.Close()
	b.AddMac(macHost)

	go func() {
		for {
			f, err := proto.ReadFrame(macPeer)
			if err != nil {
				return
			}
			switch f.Op {
			case proto.OpPing:
				_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpPing, Flags: proto.FlagResp, Seq: f.Seq, Payload: f.Payload})
			case proto.OpShellExec:
				out := append([]byte{proto.ShellStdout}, []byte("hello from os9\n")...)
				_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpShellExec, Flags: proto.FlagResp | proto.FlagMore, Seq: f.Seq, Payload: out})
				cwd := "untitled:os9d:"
				eof := make([]byte, 5+len(cwd))
				eof[4] = byte(len(cwd))
				copy(eof[5:], cwd)
				_ = proto.WriteFrame(macPeer, proto.Frame{Op: proto.OpShellExec, Flags: proto.FlagResp | proto.FlagEOF, Seq: f.Seq, Payload: eof})
			}
		}
	}()

	// Open persistent OP_SESSION
	shCli, shSrv := net.Pipe()
	shDone := make(chan struct{})
	go func() {
		defer close(shDone)
		b.HandleCtl(shSrv)
	}()
	defer func() {
		_ = shCli.Close()
		<-shDone
	}()

	if err := proto.WriteFrame(shCli, proto.Frame{Op: proto.OpSession, Seq: 1}); err != nil {
		t.Fatalf("session write: %v", err)
	}
	ack, err := proto.ReadFrame(shCli)
	if err != nil || ack.Op != proto.OpSession {
		t.Fatalf("session ack: %+v err=%v", ack, err)
	}

	// Verify another CLI connection works while the session sits idle!
	cli2, srv2 := net.Pipe()
	c2Done := make(chan struct{})
	go func() {
		defer close(c2Done)
		b.HandleCtl(srv2)
	}()
	if err := proto.WriteFrame(cli2, proto.Frame{Op: proto.OpPing, Seq: 2, Payload: []byte("ok")}); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	pResp, err := proto.ReadFrame(cli2)
	if err != nil || string(pResp.Payload) != "ok" {
		t.Fatalf("ping resp: %+v err=%v", pResp, err)
	}
	_ = cli2.Close()
	<-c2Done

	// Run two shell commands back-to-back on the SAME persistent connection.
	for i := 0; i < 2; i++ {
		pl := make([]byte, 8)
		binary.BigEndian.PutUint16(pl[0:2], 10)
		binary.BigEndian.PutUint16(pl[2:4], 4)
		copy(pl[4:], "echo")
		if err := proto.WriteFrame(shCli, proto.Frame{Op: proto.OpShellExec, Seq: uint16(10 + i), Payload: pl}); err != nil {
			t.Fatalf("shell write %d: %v", i, err)
		}
		fr1, err := proto.ReadFrame(shCli)
		if err != nil || (fr1.Flags&proto.FlagMore) == 0 || string(fr1.Payload[1:]) != "hello from os9\n" {
			t.Fatalf("shell stream %d: %+v err=%v", i, fr1, err)
		}
		fr2, err := proto.ReadFrame(shCli)
		if err != nil || (fr2.Flags&proto.FlagEOF) == 0 || string(fr2.Payload[5:]) != "untitled:os9d:" {
			t.Fatalf("shell eof %d: %+v err=%v", i, fr2, err)
		}
	}
}

type fakeAddrConn struct {
	net.Conn
	addr net.Addr
}

func (f *fakeAddrConn) RemoteAddr() net.Addr { return f.addr }

func mockInfoPayload(sysVer, ramTotal uint32, machine string) []byte {
	out := make([]byte, 25+len(machine))
	binary.BigEndian.PutUint32(out[0:4], proto.ProtoVer)
	binary.BigEndian.PutUint32(out[4:8], sysVer)
	binary.BigEndian.PutUint32(out[8:12], ramTotal/2)
	binary.BigEndian.PutUint32(out[12:16], ramTotal)
	binary.BigEndian.PutUint32(out[16:20], 42)
	binary.BigEndian.PutUint16(out[20:22], proto.MaxPayload)
	out[24] = byte(len(machine))
	copy(out[25:], machine)
	return out
}

func startMockMac(t *testing.T, tag string, sysVer, ramTotal uint32, machine string, blockPing chan struct{}) (net.Conn, func()) {
	t.Helper()
	host, peer := net.Pipe()
	go func() {
		for {
			f, err := proto.ReadFrame(peer)
			if err != nil {
				return
			}
			switch f.Op {
			case proto.OpInfo:
				_ = proto.WriteFrame(peer, proto.Frame{
					Op:      proto.OpInfo,
					Flags:   proto.FlagResp,
					Seq:     f.Seq,
					Payload: mockInfoPayload(sysVer, ramTotal, machine),
				})
			case proto.OpPing:
				if blockPing != nil && string(f.Payload) == "block" {
					<-blockPing
				}
				reply := append([]byte(tag+":"), f.Payload...)
				_ = proto.WriteFrame(peer, proto.Frame{
					Op:      proto.OpPing,
					Flags:   proto.FlagResp,
					Seq:     f.Seq,
					Payload: reply,
				})
			}
		}
	}()
	return host, func() { _ = peer.Close() }
}

func ctlCall(t *testing.T, b *Bridge, frames ...proto.Frame) []proto.Frame {
	t.Helper()
	cli, srv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.HandleCtl(srv)
	}()
	var resps []proto.Frame
	for _, fr := range frames {
		if err := proto.WriteFrame(cli, fr); err != nil {
			t.Fatalf("ctl write op=0x%02x: %v", fr.Op, err)
		}
		r, err := proto.ReadFrame(cli)
		if err != nil {
			t.Fatalf("ctl read op=0x%02x: %v", fr.Op, err)
		}
		resps = append(resps, r)
		if (r.Flags & proto.FlagErr) != 0 {
			break
		}
	}
	_ = cli.Close()
	<-done
	return resps
}

func TestBridgeMultiMacSelectNameAndList(t *testing.T) {
	b := &Bridge{}
	defer b.CloseAll()

	c1, close1 := startMockMac(t, "mac1", 0x0922, 256*1024*1024, "PowerMac G4", nil)
	defer close1()
	c2, close2 := startMockMac(t, "mac2", 0x0904, 128*1024*1024, "PowerMac G3", nil)
	defer close2()

	m1 := b.AddMac(&fakeAddrConn{Conn: c1, addr: &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 49152}})
	m2 := b.AddMac(&fakeAddrConn{Conn: c2, addr: &net.TCPAddr{IP: net.ParseIP("192.168.1.20"), Port: 49153}})
	b.ProbeMac(m1)
	b.ProbeMac(m2)

	// Unselected ping must fail cleanly when >1 Macs are connected.
	res := ctlCall(t, b, proto.Frame{Op: proto.OpPing, Seq: 1, Payload: []byte("hi")})
	if (res[0].Flags & proto.FlagErr) == 0 {
		t.Fatalf("expected error on unselected ping with 2 Macs, got %+v", res[0])
	}
	if !strings.Contains(proto.ParseError(res[0].Payload).Error(), "multiple Macs connected") {
		t.Fatalf("unexpected error: %v", proto.ParseError(res[0].Payload))
	}

	// Name Mac #1 -> "g4-tower" and Mac #2 -> "g3-beige".
	pt1, _ := proto.PackPStr("1")
	pn1, _ := proto.PackPStr("g4-tower")
	res = ctlCall(t, b, proto.Frame{Op: proto.OpNameMac, Seq: 2, Payload: append(pt1, pn1...)})
	if (res[0].Flags & proto.FlagErr) != 0 {
		t.Fatalf("name mac1 failed: %v", proto.ParseError(res[0].Payload))
	}

	pt2, _ := proto.PackPStr("192.168.1.20")
	pn2, _ := proto.PackPStr("g3-beige")
	res = ctlCall(t, b, proto.Frame{Op: proto.OpNameMac, Seq: 3, Payload: append(pt2, pn2...)})
	if (res[0].Flags & proto.FlagErr) != 0 {
		t.Fatalf("name mac2 failed: %v", proto.ParseError(res[0].Payload))
	}

	// Duplicate alias and numeric alias should be rejected.
	if _, err := b.NameMac("2", "G4-TOWER"); err == nil {
		t.Fatalf("expected duplicate alias error")
	}
	if _, err := b.NameMac("2", "123"); err == nil {
		t.Fatalf("expected numeric alias error")
	}

	// OP_LIST_MACS should return both with probed metadata and aliases.
	res = ctlCall(t, b, proto.Frame{Op: proto.OpListMacs, Seq: 4})
	list, err := proto.UnpackMacList(res[0].Payload)
	if err != nil {
		t.Fatalf("UnpackMacList: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("list len = %d, want 2", len(list))
	}
	if list[0].ID != 1 || list[0].Name != "g4-tower" || list[0].Machine != "PowerMac G4" || list[0].OSVer != 0x0922 {
		t.Fatalf("unexpected list[0]: %+v", list[0])
	}
	if list[1].ID != 2 || list[1].Name != "g3-beige" || list[1].Machine != "PowerMac G3" || list[1].OSVer != 0x0904 {
		t.Fatalf("unexpected list[1]: %+v", list[1])
	}

	// Route via ID, alias, IP, and unique alias prefix.
	cases := []struct {
		target string
		want   string
	}{
		{"1", "mac1:ok"},
		{"#2", "mac2:ok"},
		{"g4-tower", "mac1:ok"},
		{"G3-BEIGE", "mac2:ok"},
		{"192.168.1.10", "mac1:ok"},
		{"192.168.1.20:49153", "mac2:ok"},
		{"g4", "mac1:ok"},
	}
	for _, tc := range cases {
		ps, _ := proto.PackPStr(tc.target)
		res := ctlCall(t, b,
			proto.Frame{Op: proto.OpSelectMac, Seq: 1, Payload: ps},
			proto.Frame{Op: proto.OpPing, Seq: 2, Payload: []byte("ok")},
		)
		if len(res) != 2 || (res[1].Flags&proto.FlagErr) != 0 {
			t.Fatalf("target %q failed: %+v", tc.target, res)
		}
		if string(res[1].Payload) != tc.want {
			t.Fatalf("target %q got %q, want %q", tc.target, res[1].Payload, tc.want)
		}
	}

	// Ambiguous prefix "g" matches both g4-tower and g3-beige.
	ps, _ := proto.PackPStr("g")
	res = ctlCall(t, b, proto.Frame{Op: proto.OpSelectMac, Seq: 1, Payload: ps})
	if (res[0].Flags & proto.FlagErr) == 0 {
		t.Fatalf("expected ambiguity error for prefix 'g'")
	}
}

func TestBridgeMultiMacParallelTransactions(t *testing.T) {
	b := &Bridge{}
	defer b.CloseAll()

	unblockMac1 := make(chan struct{})
	c1, close1 := startMockMac(t, "mac1", 0x0922, 256*1024*1024, "G4", unblockMac1)
	defer close1()
	c2, close2 := startMockMac(t, "mac2", 0x0922, 128*1024*1024, "G3", nil)
	defer close2()

	b.AddMac(c1)
	b.AddMac(c2)

	// Start a blocking request on Mac #1.
	mac1Done := make(chan string, 1)
	go func() {
		ps, _ := proto.PackPStr("1")
		res := ctlCall(t, b,
			proto.Frame{Op: proto.OpSelectMac, Seq: 1, Payload: ps},
			proto.Frame{Op: proto.OpPing, Seq: 2, Payload: []byte("block")},
		)
		mac1Done <- string(res[1].Payload)
	}()

	// Give Mac #1's request a moment to enter its in-flight state.
	time.Sleep(30 * time.Millisecond)

	// Mac #2 must complete immediately without being blocked by Mac #1!
	mac2Done := make(chan string, 1)
	go func() {
		ps, _ := proto.PackPStr("2")
		res := ctlCall(t, b,
			proto.Frame{Op: proto.OpSelectMac, Seq: 1, Payload: ps},
			proto.Frame{Op: proto.OpPing, Seq: 2, Payload: []byte("fast")},
		)
		mac2Done <- string(res[1].Payload)
	}()

	select {
	case got := <-mac2Done:
		if got != "mac2:fast" {
			t.Fatalf("mac2 got %q, want mac2:fast", got)
		}
	case <-time.After(2 * time.Second):
		close(unblockMac1)
		t.Fatal("Mac #2 was blocked by Mac #1's in-flight request")
	}

	close(unblockMac1)
	if got := <-mac1Done; got != "mac1:block" {
		t.Fatalf("mac1 got %q, want mac1:block", got)
	}
}

func TestBridgeHealthCheckAndPinnedSession(t *testing.T) {
	b := &Bridge{}
	defer b.CloseAll()

	c1, close1 := startMockMac(t, "mac1", 0x0922, 256*1024*1024, "G4", nil)
	c2, close2 := startMockMac(t, "mac2", 0x0922, 128*1024*1024, "G3", nil)
	defer close2()

	b.AddMac(c1)

	// Open a pinned session while only Mac #1 is connected.
	shCli, shSrv := net.Pipe()
	shDone := make(chan struct{})
	go func() {
		defer close(shDone)
		b.HandleCtl(shSrv)
	}()
	defer func() {
		_ = shCli.Close()
		<-shDone
	}()

	if err := proto.WriteFrame(shCli, proto.Frame{Op: proto.OpSelectMac, Seq: 1}); err != nil {
		t.Fatalf("select write: %v", err)
	}
	selResp, err := proto.ReadFrame(shCli)
	if err != nil || (selResp.Flags&proto.FlagErr) != 0 {
		t.Fatalf("select resp: %+v err=%v", selResp, err)
	}
	if err := proto.WriteFrame(shCli, proto.Frame{Op: proto.OpSession, Seq: 2}); err != nil {
		t.Fatalf("session write: %v", err)
	}
	if _, err := proto.ReadFrame(shCli); err != nil {
		t.Fatalf("session ack: %v", err)
	}

	// Now connect Mac #2 mid-session; the pinned session MUST keep talking to Mac #1!
	b.AddMac(c2)

	if err := proto.WriteFrame(shCli, proto.Frame{Op: proto.OpPing, Seq: 3, Payload: []byte("stay")}); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	pResp, err := proto.ReadFrame(shCli)
	if err != nil || string(pResp.Payload) != "mac1:stay" {
		t.Fatalf("pinned session got %q (err=%v), want mac1:stay", pResp.Payload, err)
	}

	// Disconnect Mac #1 silently and verify HealthCheckOnce prunes it.
	close1()
	b.HealthCheckOnce()

	list := b.ListMacs()
	if len(list) != 1 || list[0].ID != 2 {
		t.Fatalf("after health check, list = %+v, want only Mac #2", list)
	}

	// With only Mac #2 remaining, default unselected ping works again!
	res := ctlCall(t, b, proto.Frame{Op: proto.OpPing, Seq: 1, Payload: []byte("solo")})
	if string(res[0].Payload) != "mac2:solo" {
		t.Fatalf("solo ping got %q, want mac2:solo", res[0].Payload)
	}
}
