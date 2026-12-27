package proto

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	orig := Frame{
		Op:      OpPing,
		Flags:   FlagResp,
		Seq:     0x1234,
		Payload: []byte("hello\x00world"),
	}
	if err := WriteFrame(&buf, orig); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Op != orig.Op || got.Flags != orig.Flags || got.Seq != orig.Seq || !bytes.Equal(got.Payload, orig.Payload) {
		t.Fatalf("mismatch: got %+v want %+v", got, orig)
	}
}

func TestReadFrameIntoZeroAlloc(t *testing.T) {
	var buf bytes.Buffer
	scratch := make([]byte, HdrSize+MaxPayload)
	payload := bytes.Repeat([]byte{0xAB}, 4096)
	orig := Frame{Op: OpGet, Flags: FlagResp | FlagMore, Seq: 9, Payload: payload}
	if err := WriteFrame(&buf, orig); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrameInto(&buf, scratch)
	if err != nil {
		t.Fatalf("ReadFrameInto: %v", err)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestAdler32Wikipedia(t *testing.T) {
	// RFC 1950 / standard test vector: Adler32("Wikipedia") == 0x11E60398
	got := Adler32Update(1, []byte("Wikipedia"))
	if got != 0x11E60398 {
		t.Fatalf("Adler32(Wikipedia) = 0x%08X, want 0x11E60398", got)
	}
	// Streaming split must match single pass
	s := Adler32Update(1, []byte("Wiki"))
	s = Adler32Update(s, []byte("pedia"))
	if s != 0x11E60398 {
		t.Fatalf("streaming Adler32 mismatch: 0x%08X", s)
	}
}

func TestPStrRoundTrip(t *testing.T) {
	raw, err := PackPStr("MacOS9:System Folder:os9d")
	if err != nil {
		t.Fatalf("PackPStr: %v", err)
	}
	got, end, err := UnpackPStr(raw, 0)
	if err != nil {
		t.Fatalf("UnpackPStr: %v", err)
	}
	if got != "MacOS9:System Folder:os9d" || end != len(raw) {
		t.Fatalf("got (%q, %d), want (%q, %d)", got, end, "MacOS9:System Folder:os9d", len(raw))
	}
}

func TestErrorFrame(t *testing.T) {
	f := MakeErrorFrame(OpStat, 7, -43, "fnfErr")
	err := ParseError(f.Payload)
	oe, ok := err.(*OS9Error)
	if !ok {
		t.Fatalf("expected *OS9Error, got %T", err)
	}
	if oe.Code != -43 || oe.Msg != "fnfErr" {
		t.Fatalf("unexpected error: %+v", oe)
	}
}

func TestMacListRoundTrip(t *testing.T) {
	want := []MacInfo{
		{
			ID:            1,
			OSVer:         0x0922,
			RAMTotal:      256 * 1024 * 1024,
			ConnectedUnix: 1700000000,
			Name:          "g4-tower",
			RemoteAddr:    "192.168.1.50:49152",
			Machine:       "PowerMac G3/G4",
		},
		{
			ID:            2,
			OSVer:         0x0904,
			RAMTotal:      128 * 1024 * 1024,
			ConnectedUnix: 1700000123,
			Name:          "",
			RemoteAddr:    "127.0.0.1:54321",
			Machine:       "PowerPC Mac",
		},
	}
	raw, err := PackMacList(want)
	if err != nil {
		t.Fatalf("PackMacList: %v", err)
	}
	got, err := UnpackMacList(raw)
	if err != nil {
		t.Fatalf("UnpackMacList: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestSelectMacRespRoundTrip(t *testing.T) {
	raw, err := PackSelectMacResp(7, "beige-g3", "10.0.0.5:50000")
	if err != nil {
		t.Fatalf("PackSelectMacResp: %v", err)
	}
	id, name, addr, err := UnpackSelectMacResp(raw)
	if err != nil {
		t.Fatalf("UnpackSelectMacResp: %v", err)
	}
	if id != 7 || name != "beige-g3" || addr != "10.0.0.5:50000" {
		t.Fatalf("got (%d, %q, %q)", id, name, addr)
	}
}

func BenchmarkWriteReadFrame32K(b *testing.B) {
	payload := make([]byte, MaxPayload)
	scratch := make([]byte, HdrSize+MaxPayload)
	var wire bytes.Buffer
	wire.Grow(HdrSize + MaxPayload)
	f := Frame{Op: OpGet, Flags: FlagResp | FlagMore, Seq: 1, Payload: payload}
	b.SetBytes(MaxPayload)
	b.ReportAllocs()
	for b.Loop() {
		wire.Reset()
		if err := WriteFrame(&wire, f); err != nil {
			b.Fatal(err)
		}
		if _, err := ReadFrameInto(&wire, scratch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAdler32_32K(b *testing.B) {
	payload := make([]byte, MaxPayload)
	for i := range payload {
		payload[i] = byte(i)
	}
	b.SetBytes(MaxPayload)
	b.ReportAllocs()
	for b.Loop() {
		_ = Adler32Update(1, payload)
	}
}
