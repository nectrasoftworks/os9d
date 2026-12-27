package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	ProtoVer   = 3
	HdrSize    = 8
	MaxPayload = 32768

	// Flags
	FlagResp     = 0x01
	FlagErr      = 0x02
	FlagMore     = 0x04
	FlagEOF      = 0x08
	FlagRsrc     = 0x10
	FlagChecksum = 0x20
	FlagAppend   = 0x40

	// Core opcodes
	OpPing       = 0x01
	OpInfo       = 0x02
	OpReboot     = 0x03
	OpShutdown   = 0x04
	OpSelfUpdate = 0x05
	OpSession    = 0x06 // bridge-local persistent interactive session handshake
	OpListMacs   = 0x07 // bridge-local list connected Mac OS 9 daemons
	OpSelectMac  = 0x08 // bridge-local bind control connection to a specific Mac
	OpNameMac    = 0x09 // bridge-local assign a friendly alias to a connected Mac

	// Filesystem opcodes
	OpStat     = 0x10
	OpLs       = 0x11
	OpGet      = 0x12
	OpPutBegin = 0x13
	OpPutData  = 0x14
	OpMkdir    = 0x15
	OpRm       = 0x16
	OpMv       = 0x17
	OpPutAbort = 0x18
	OpCp       = 0x19
	OpLock     = 0x1A
	OpTouch    = 0x1B
	OpChType   = 0x1C
	OpDf       = 0x1D

	// Process & Execution opcodes
	OpPs     = 0x20
	OpLaunch = 0x21
	OpQuit   = 0x22
	OpKill   = 0x23
	OpExec      = 0x24
	OpSelect    = 0x25
	OpForceQuit = 0x26

	// Input injection opcodes
	OpMove  = 0x30
	OpClick = 0x31
	OpKey   = 0x32
	OpType  = 0x33

	// Input modifier bitmask
	ModCmd   = 0x01
	ModShift = 0x02
	ModOpt   = 0x04
	ModCtrl  = 0x08

	// Screen capture opcodes
	OpScreenshot = 0x40
	OpWinBounds  = 0x41

	// Native Mac OS 9 shell opcodes
	OpShellExec     = 0x50
	OpShellComplete = 0x51

	// OP_SHELL_EXEC stream IDs
	ShellStdout = 1
	ShellStderr = 2
)

var errNames = map[int32]string{
	-1:   "ERR_BAD_FRAME",
	-2:   "ERR_UNKNOWN_OP",
	-3:   "ERR_BUSY",
	-4:   "ERR_TIMEOUT",
	-5:   "ERR_TOO_LARGE",
	-6:   "ERR_NO_TOOLSERVER",
	-7:   "ERR_LEN_MISMATCH",
	-8:   "ERR_CHECKSUM",
	-43:  "fnfErr (file not found)",
	-48:  "dupFNErr (duplicate name)",
	-120: "dirNFErr (directory not found)",
	-600: "procNotFound",
}

// OS9Error represents a protocol or Classic Mac OSErr returned by os9d.
type OS9Error struct {
	Code int32
	Msg  string
}

func (e *OS9Error) Error() string {
	msg := e.Msg
	if msg == "" {
		if name, ok := errNames[e.Code]; ok {
			msg = name
		} else {
			msg = fmt.Sprintf("OSErr %d", e.Code)
		}
	}
	return fmt.Sprintf("os9 error %d: %s", e.Code, msg)
}

// Frame is a single wire frame: [len:4][op:1][flags:1][seq:2][payload].
type Frame struct {
	Op      uint8
	Flags   uint8
	Seq     uint16
	Payload []byte
}

var txPool = sync.Pool{
	New: func() any {
		b := make([]byte, HdrSize+MaxPayload)
		return &b
	},
}

// WriteFrame coalesces header and payload into a single write syscall using a
// pooled buffer (zero steady-state heap allocations).
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayload {
		return fmt.Errorf("payload too large: %d > %d", len(f.Payload), MaxPayload)
	}
	total := HdrSize + len(f.Payload)
	bp := txPool.Get().(*[]byte)
	buf := (*bp)[:total]
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(f.Payload)))
	buf[4] = f.Op
	buf[5] = f.Flags
	binary.BigEndian.PutUint16(buf[6:8], f.Seq)
	if len(f.Payload) > 0 {
		copy(buf[HdrSize:], f.Payload)
	}
	_, err := w.Write(buf)
	txPool.Put(bp)
	return err
}

// ReadFrame reads a single frame, allocating a payload slice of exact length.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [HdrSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	length := binary.BigEndian.Uint32(hdr[0:4])
	if length > MaxPayload {
		return Frame{}, fmt.Errorf("invalid frame length: %d", length)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Op:      hdr[4],
		Flags:   hdr[5],
		Seq:     binary.BigEndian.Uint16(hdr[6:8]),
		Payload: payload,
	}, nil
}

// ReadFrameInto reads a single frame into caller-provided storage (zero allocs).
func ReadFrameInto(r io.Reader, scratch []byte) (Frame, error) {
	if len(scratch) < HdrSize+MaxPayload {
		return Frame{}, fmt.Errorf("scratch buffer too small: %d", len(scratch))
	}
	if _, err := io.ReadFull(r, scratch[:HdrSize]); err != nil {
		return Frame{}, err
	}
	length := binary.BigEndian.Uint32(scratch[0:4])
	if length > MaxPayload {
		return Frame{}, fmt.Errorf("invalid frame length: %d", length)
	}
	var payload []byte
	if length > 0 {
		payload = scratch[HdrSize : HdrSize+length]
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Op:      scratch[4],
		Flags:   scratch[5],
		Seq:     binary.BigEndian.Uint16(scratch[6:8]),
		Payload: payload,
	}, nil
}

// Adler32Update matches the Mac OS 9 unrolled RFC 1950 implementation exactly.
func Adler32Update(adler uint32, buf []byte) uint32 {
	s1 := adler & 0xFFFF
	s2 := (adler >> 16) & 0xFFFF
	const nmax = 5552

	for len(buf) > 0 {
		tlen := len(buf)
		if tlen > nmax {
			tlen = nmax
		}
		chunk := buf[:tlen]
		buf = buf[tlen:]
		for len(chunk) >= 8 {
			s1 += uint32(chunk[0])
			s2 += s1
			s1 += uint32(chunk[1])
			s2 += s1
			s1 += uint32(chunk[2])
			s2 += s1
			s1 += uint32(chunk[3])
			s2 += s1
			s1 += uint32(chunk[4])
			s2 += s1
			s1 += uint32(chunk[5])
			s2 += s1
			s1 += uint32(chunk[6])
			s2 += s1
			s1 += uint32(chunk[7])
			s2 += s1
			chunk = chunk[8:]
		}
		for _, b := range chunk {
			s1 += uint32(b)
			s2 += s1
		}
		s1 %= 65521
		s2 %= 65521
	}
	return (s2 << 16) | s1
}

func ParseError(payload []byte) error {
	if len(payload) < 4 {
		return &OS9Error{Code: -1, Msg: "malformed error frame"}
	}
	code := int32(binary.BigEndian.Uint32(payload[0:4]))
	return &OS9Error{Code: code, Msg: string(payload[4:])}
}

func MakeErrorFrame(op uint8, seq uint16, code int32, msg string) Frame {
	pl := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint32(pl[0:4], uint32(code))
	copy(pl[4:], msg)
	return Frame{Op: op, Flags: FlagResp | FlagErr, Seq: seq, Payload: pl}
}

func PackPStr(s string) ([]byte, error) {
	if len(s) > 255 {
		return nil, errors.New("pascal string exceeds 255 bytes")
	}
	out := make([]byte, 1+len(s))
	out[0] = byte(len(s))
	copy(out[1:], s)
	return out, nil
}

func UnpackPStr(data []byte, off int) (string, int, error) {
	if off >= len(data) {
		return "", off, io.ErrUnexpectedEOF
	}
	n := int(data[off])
	off++
	if off+n > len(data) {
		return "", off, io.ErrUnexpectedEOF
	}
	return string(data[off : off+n]), off + n, nil
}

func PackFourCC(s string) [4]byte {
	var out [4]byte
	for i := 0; i < 4; i++ {
		if i < len(s) {
			out[i] = s[i]
		} else {
			out[i] = ' '
		}
	}
	return out
}

func UnpackFourCC(b []byte) string {
	if len(b) < 4 {
		return string(b)
	}
	return string(b[:4])
}

// MacInfo describes a connected Mac OS 9 daemon returned by OpListMacs.
type MacInfo struct {
	ID            uint32
	OSVer         uint32
	RAMTotal      uint32
	ConnectedUnix int64
	Flags         uint8
	Name          string
	RemoteAddr    string
	Machine       string
}

func PackMacList(macs []MacInfo) ([]byte, error) {
	if len(macs) > 0xFFFF {
		return nil, fmt.Errorf("too many Macs: %d", len(macs))
	}
	out := make([]byte, 2, 2+len(macs)*64)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(macs)))
	for _, m := range macs {
		var hdr [21]byte
		binary.BigEndian.PutUint32(hdr[0:4], m.ID)
		binary.BigEndian.PutUint32(hdr[4:8], m.OSVer)
		binary.BigEndian.PutUint32(hdr[8:12], m.RAMTotal)
		binary.BigEndian.PutUint64(hdr[12:20], uint64(m.ConnectedUnix))
		hdr[20] = m.Flags
		pname, err := PackPStr(m.Name)
		if err != nil {
			return nil, err
		}
		paddr, err := PackPStr(m.RemoteAddr)
		if err != nil {
			return nil, err
		}
		pmach, err := PackPStr(m.Machine)
		if err != nil {
			return nil, err
		}
		entryLen := len(hdr) + len(pname) + len(paddr) + len(pmach)
		if len(out)+entryLen > MaxPayload {
			return nil, fmt.Errorf("Mac list exceeds max payload (%d bytes)", MaxPayload)
		}
		out = append(out, hdr[:]...)
		out = append(out, pname...)
		out = append(out, paddr...)
		out = append(out, pmach...)
	}
	return out, nil
}

func UnpackMacList(data []byte) ([]MacInfo, error) {
	if len(data) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	count := int(binary.BigEndian.Uint16(data[0:2]))
	off := 2
	out := make([]MacInfo, 0, count)
	for i := 0; i < count; i++ {
		if off+21 > len(data) {
			return nil, io.ErrUnexpectedEOF
		}
		var m MacInfo
		m.ID = binary.BigEndian.Uint32(data[off : off+4])
		m.OSVer = binary.BigEndian.Uint32(data[off+4 : off+8])
		m.RAMTotal = binary.BigEndian.Uint32(data[off+8 : off+12])
		m.ConnectedUnix = int64(binary.BigEndian.Uint64(data[off+12 : off+20]))
		m.Flags = data[off+20]
		off += 21

		var err error
		m.Name, off, err = UnpackPStr(data, off)
		if err != nil {
			return nil, err
		}
		m.RemoteAddr, off, err = UnpackPStr(data, off)
		if err != nil {
			return nil, err
		}
		m.Machine, off, err = UnpackPStr(data, off)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func PackSelectMacResp(id uint32, name, remoteAddr string) ([]byte, error) {
	pname, err := PackPStr(name)
	if err != nil {
		return nil, err
	}
	paddr, err := PackPStr(remoteAddr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4, 4+len(pname)+len(paddr))
	binary.BigEndian.PutUint32(out[0:4], id)
	out = append(out, pname...)
	out = append(out, paddr...)
	return out, nil
}

func UnpackSelectMacResp(data []byte) (uint32, string, string, error) {
	if len(data) < 4 {
		return 0, "", "", io.ErrUnexpectedEOF
	}
	id := binary.BigEndian.Uint32(data[0:4])
	name, off, err := UnpackPStr(data, 4)
	if err != nil {
		return 0, "", "", err
	}
	addr, _, err := UnpackPStr(data, off)
	if err != nil {
		return 0, "", "", err
	}
	return id, name, addr, nil
}
