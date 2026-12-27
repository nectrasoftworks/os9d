package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"os9host/proto"
)

// MacClient represents a single connected Mac OS 9 daemon.
// Lock ordering hierarchy (strictly acyclic): txMu -> Bridge.mu -> infoMu.
type MacClient struct {
	id          uint32
	conn        net.Conn
	remoteAddr  string
	connectedAt time.Time

	// Protected by Bridge.mu.
	name string

	// Protected by infoMu.
	infoMu   sync.RWMutex
	machine  string
	osVer    uint32
	ramTotal uint32

	// Serializes wire transactions on this specific Mac so multiple Macs
	// execute concurrently without blocking one another.
	txMu   sync.Mutex
	closed bool
}

type Bridge struct {
	mu     sync.Mutex
	nextID uint32
	macs   map[uint32]*MacClient
}

// AddMac registers a newly connected Mac OS 9 daemon and returns its handle.
func (b *Bridge) AddMac(conn net.Conn) *MacClient {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	b.mu.Lock()
	if b.macs == nil {
		b.macs = make(map[uint32]*MacClient)
	}
	b.nextID++
	m := &MacClient{
		id:          b.nextID,
		conn:        conn,
		remoteAddr:  conn.RemoteAddr().String(),
		connectedAt: time.Now(),
	}
	b.macs[m.id] = m
	total := len(b.macs)
	b.mu.Unlock()

	log.Printf("[os9d] Mac #%d connected from %s (%d connected)", m.id, m.remoteAddr, total)
	return m
}

// dropMacLocked closes a Mac connection and removes it from the registry.
// Caller MUST hold m.txMu.
func (b *Bridge) dropMacLocked(m *MacClient) {
	if m.closed {
		return
	}
	m.closed = true
	_ = m.conn.Close()

	b.mu.Lock()
	name := m.name
	removed := false
	if b.macs[m.id] == m {
		delete(b.macs, m.id)
		removed = true
	}
	remaining := len(b.macs)
	b.mu.Unlock()

	if removed {
		if name != "" {
			log.Printf("[os9d] Mac #%d %q (%s) disconnected (%d connected)", m.id, name, m.remoteAddr, remaining)
		} else {
			log.Printf("[os9d] Mac #%d (%s) disconnected (%d connected)", m.id, m.remoteAddr, remaining)
		}
	}
}

// CloseAll closes all connected Mac sockets (used on daemon shutdown).
func (b *Bridge) CloseAll() {
	b.mu.Lock()
	snapshot := make([]*MacClient, 0, len(b.macs))
	for _, m := range b.macs {
		snapshot = append(snapshot, m)
	}
	b.mu.Unlock()

	for _, m := range snapshot {
		m.txMu.Lock()
		b.dropMacLocked(m)
		m.txMu.Unlock()
	}
}

// ProbeMac queries OP_INFO once on a newly connected Mac to populate metadata.
func (b *Bridge) ProbeMac(m *MacClient) {
	m.txMu.Lock()
	defer m.txMu.Unlock()
	if m.closed {
		return
	}

	bp := rxPool.Get().(*[]byte)
	defer rxPool.Put(bp)
	scratch := *bp

	_ = m.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := proto.WriteFrame(m.conn, proto.Frame{Op: proto.OpInfo, Seq: 0}); err != nil {
		b.dropMacLocked(m)
		return
	}
	resp, err := proto.ReadFrameInto(m.conn, scratch)
	if err != nil {
		b.dropMacLocked(m)
		return
	}
	_ = m.conn.SetDeadline(time.Time{})

	if (resp.Flags&proto.FlagErr) != 0 || resp.Op != proto.OpInfo || len(resp.Payload) < 25 {
		return
	}
	sysVer := binary.BigEndian.Uint32(resp.Payload[4:8])
	ramTotal := binary.BigEndian.Uint32(resp.Payload[12:16])
	mach, _, err := proto.UnpackPStr(resp.Payload, 24)
	if err != nil {
		return
	}

	m.infoMu.Lock()
	m.osVer = sysVer
	m.ramTotal = ramTotal
	m.machine = mach
	m.infoMu.Unlock()

	log.Printf("[os9d] Mac #%d identified: %s (OS 0x%04X, %d MB)", m.id, mach, sysVer, ramTotal/(1024*1024))
}

// HealthCheckOnce pings every idle Mac to prune silently disconnected peers.
func (b *Bridge) HealthCheckOnce() {
	b.mu.Lock()
	snapshot := make([]*MacClient, 0, len(b.macs))
	for _, m := range b.macs {
		snapshot = append(snapshot, m)
	}
	b.mu.Unlock()

	var wg sync.WaitGroup
	for _, m := range snapshot {
		wg.Add(1)
		go func(m *MacClient) {
			defer wg.Done()
			// Skip Macs currently busy executing a client request.
			if !m.txMu.TryLock() {
				return
			}
			defer m.txMu.Unlock()
			if m.closed {
				return
			}

			bp := rxPool.Get().(*[]byte)
			defer rxPool.Put(bp)
			scratch := *bp

			_ = m.conn.SetDeadline(time.Now().Add(5 * time.Second))
			if err := proto.WriteFrame(m.conn, proto.Frame{Op: proto.OpPing, Seq: 0, Payload: []byte("hc")}); err != nil {
				b.dropMacLocked(m)
				return
			}
			resp, err := proto.ReadFrameInto(m.conn, scratch)
			if err != nil || resp.Op != proto.OpPing {
				b.dropMacLocked(m)
				return
			}
			_ = m.conn.SetDeadline(time.Time{})
		}(m)
	}
	wg.Wait()
}

// StartHealthCheck periodically probes idle Macs until stop is closed.
func (b *Bridge) StartHealthCheck(interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				b.HealthCheckOnce()
			case <-stop:
				return
			}
		}
	}()
}

// ListMacs returns metadata for all currently connected Macs sorted by ID.
func (b *Bridge) ListMacs() []proto.MacInfo {
	b.mu.Lock()
	defer b.mu.Unlock()

	sorted := b.sortedMacsLocked()
	out := make([]proto.MacInfo, 0, len(sorted))
	for _, m := range sorted {
		m.infoMu.RLock()
		info := proto.MacInfo{
			ID:            m.id,
			OSVer:         m.osVer,
			RAMTotal:      m.ramTotal,
			ConnectedUnix: m.connectedAt.Unix(),
			Name:          m.name,
			RemoteAddr:    m.remoteAddr,
			Machine:       m.machine,
		}
		m.infoMu.RUnlock()
		out = append(out, info)
	}
	return out
}

func (b *Bridge) sortedMacsLocked() []*MacClient {
	sorted := make([]*MacClient, 0, len(b.macs))
	for _, m := range b.macs {
		sorted = append(sorted, m)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].id < sorted[j].id })
	return sorted
}

func formatMacLabelLocked(m *MacClient) string {
	if m.name != "" {
		return fmt.Sprintf("#%d %q (%s)", m.id, m.name, m.remoteAddr)
	}
	return fmt.Sprintf("#%d (%s)", m.id, m.remoteAddr)
}

func formatMacLabelsLocked(ms []*MacClient) string {
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = formatMacLabelLocked(m)
	}
	return strings.Join(parts, ", ")
}

func parseMacID(s string) (uint32, bool) {
	s = strings.TrimPrefix(s, "#")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint32(v), true
}

func (b *Bridge) resolveMacLocked(target string) (*MacClient, error) {
	if len(b.macs) == 0 {
		return nil, fmt.Errorf("Mac OS 9 daemon not connected")
	}

	sorted := b.sortedMacsLocked()
	t := strings.TrimSpace(target)
	if t == "" {
		if len(sorted) == 1 {
			return sorted[0], nil
		}
		return nil, fmt.Errorf("multiple Macs connected (%d); specify -mac <id|name|addr> or OS9_MAC: %s",
			len(sorted), formatMacLabelsLocked(sorted))
	}

	// 1. Exact numeric ID ("1" or "#1").
	if id, ok := parseMacID(t); ok {
		if m, exists := b.macs[id]; exists {
			return m, nil
		}
	}

	// 2. Exact alias (case-insensitive).
	for _, m := range sorted {
		if m.name != "" && strings.EqualFold(m.name, t) {
			return m, nil
		}
	}

	// 3. Exact remoteAddr ("ip:port").
	var addrMatches []*MacClient
	for _, m := range sorted {
		if m.remoteAddr == t {
			addrMatches = append(addrMatches, m)
		}
	}
	if len(addrMatches) == 1 {
		return addrMatches[0], nil
	}
	if len(addrMatches) > 1 {
		return nil, fmt.Errorf("ambiguous Mac target %q (matches %s)", t, formatMacLabelsLocked(addrMatches))
	}

	// 4. Exact host IP (without port).
	var hostMatches []*MacClient
	for _, m := range sorted {
		if host, _, err := net.SplitHostPort(m.remoteAddr); err == nil && host == t {
			hostMatches = append(hostMatches, m)
		}
	}
	if len(hostMatches) == 1 {
		return hostMatches[0], nil
	}
	if len(hostMatches) > 1 {
		return nil, fmt.Errorf("ambiguous Mac target %q (matches %s)", t, formatMacLabelsLocked(hostMatches))
	}

	// 5. Unique alias prefix (case-insensitive).
	tl := strings.ToLower(t)
	var prefixMatches []*MacClient
	for _, m := range sorted {
		if m.name != "" && strings.HasPrefix(strings.ToLower(m.name), tl) {
			prefixMatches = append(prefixMatches, m)
		}
	}
	if len(prefixMatches) == 1 {
		return prefixMatches[0], nil
	}
	if len(prefixMatches) > 1 {
		return nil, fmt.Errorf("ambiguous Mac target %q (matches %s)", t, formatMacLabelsLocked(prefixMatches))
	}

	return nil, fmt.Errorf("no Mac matching %q (connected: %s)", t, formatMacLabelsLocked(sorted))
}

// ResolveMac finds a connected Mac by ID, alias, address, or default (when 1 Mac is connected).
func (b *Bridge) ResolveMac(target string) (*MacClient, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m, err := b.resolveMacLocked(target)
	if err != nil {
		return nil, "", err
	}
	return m, m.name, nil
}

// NameMac assigns (or clears when newName=="") an alias for a connected Mac.
func (b *Bridge) NameMac(target, newName string) (uint32, error) {
	newName = strings.TrimSpace(newName)
	if len(newName) > 64 {
		return 0, fmt.Errorf("alias too long (max 64 bytes)")
	}
	if strings.ContainsAny(newName, " \t\r\n") {
		return 0, fmt.Errorf("alias must not contain whitespace")
	}
	if _, isNum := parseMacID(newName); isNum {
		return 0, fmt.Errorf("alias %q cannot be a numeric ID", newName)
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	m, err := b.resolveMacLocked(target)
	if err != nil {
		return 0, err
	}
	if newName != "" {
		for _, other := range b.macs {
			if other != m && other.name != "" && strings.EqualFold(other.name, newName) {
				return 0, fmt.Errorf("alias %q is already used by Mac #%d", newName, other.id)
			}
		}
	}
	m.name = newName
	if newName == "" {
		log.Printf("[os9d] Mac #%d (%s) alias cleared", m.id, m.remoteAddr)
	} else {
		log.Printf("[os9d] Mac #%d (%s) named %q", m.id, m.remoteAddr, newName)
	}
	return m.id, nil
}

var rxPool = sync.Pool{
	New: func() any {
		b := make([]byte, proto.HdrSize+proto.MaxPayload)
		return &b
	},
}

// isStreamingOp reports opcodes that return 0+ FLAG_MORE frames ended by FLAG_EOF.
func isStreamingOp(op uint8) bool {
	return op == proto.OpLs || op == proto.OpGet || op == proto.OpScreenshot || op == proto.OpShellExec
}

// runOneTx executes a single request (or multi-frame PUT transaction) against
// targetMac (or the sole connected Mac when targetMac == nil) while holding
// that Mac's txMu. Returns keepAlive=false if ctl broke.
func (b *Bridge) runOneTx(ctl net.Conn, scratch []byte, targetMac *MacClient, firstReq proto.Frame) bool {
	mac := targetMac
	if mac == nil {
		var err error
		mac, _, err = b.ResolveMac("")
		if err != nil {
			_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if werr := proto.WriteFrame(ctl, proto.MakeErrorFrame(firstReq.Op, firstReq.Seq, -1, err.Error())); werr != nil {
				return false
			}
			return true
		}
	}

	mac.txMu.Lock()
	defer mac.txMu.Unlock()

	if mac.closed {
		_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := proto.WriteFrame(ctl, proto.MakeErrorFrame(firstReq.Op, firstReq.Seq, -1,
			fmt.Sprintf("Mac #%d disconnected", mac.id))); err != nil {
			return false
		}
		return true
	}

	inPut := false
	var putSeq uint16

	abortPut := func() {
		if !inPut {
			return
		}
		inPut = false
		_ = mac.conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := proto.WriteFrame(mac.conn, proto.Frame{Op: proto.OpPutAbort, Seq: putSeq}); err != nil {
			b.dropMacLocked(mac)
			return
		}
		if _, err := proto.ReadFrameInto(mac.conn, scratch); err != nil {
			b.dropMacLocked(mac)
			return
		}
		_ = mac.conn.SetDeadline(time.Time{})
	}

	req := firstReq
	for {
		rwTimeout := 30 * time.Second
		if req.Op == proto.OpExec || req.Op == proto.OpShellExec {
			rwTimeout = 180 * time.Second
		}
		_ = mac.conn.SetDeadline(time.Now().Add(rwTimeout))
		// Zero-copy forward: scratch already holds [hdr:8][payload:len].
		if _, err := mac.conn.Write(scratch[:proto.HdrSize+len(req.Payload)]); err != nil {
			_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, "write to Mac failed"))
			b.dropMacLocked(mac)
			return true
		}

		// Intermediate PUT chunks do not produce a response frame.
		if req.Op == proto.OpPutData && (req.Flags&proto.FlagEOF) == 0 {
			_ = ctl.SetReadDeadline(time.Now().Add(30 * time.Second))
			nextReq, err := proto.ReadFrameInto(ctl, scratch)
			if err != nil {
				abortPut()
				return false
			}
			req = nextReq
			continue
		}

		for {
			_ = mac.conn.SetReadDeadline(time.Now().Add(rwTimeout))
			resp, err := proto.ReadFrameInto(mac.conn, scratch)
			if err != nil {
				_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
				_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, "read from Mac failed"))
				b.dropMacLocked(mac)
				return true
			}
			_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
			// Zero-copy forward: scratch already holds [hdr:8][payload:len].
			if _, err := ctl.Write(scratch[:proto.HdrSize+len(resp.Payload)]); err != nil {
				if req.Op == proto.OpPutBegin && (resp.Flags&proto.FlagErr) == 0 {
					inPut = true
					putSeq = req.Seq
				}
				abortPut()
				return false
			}
			if (resp.Flags & proto.FlagErr) != 0 {
				if req.Op == proto.OpPutData || req.Op == proto.OpPutAbort {
					inPut = false
				}
				_ = mac.conn.SetDeadline(time.Time{})
				return true
			}
			if isStreamingOp(req.Op) &&
				(resp.Flags&proto.FlagMore) != 0 &&
				(resp.Flags&proto.FlagEOF) == 0 {
				continue
			}
			if req.Op == proto.OpPutBegin {
				inPut = true
				putSeq = req.Seq
				break // read subsequent OP_PUT_DATA frames
			}
			if req.Op == proto.OpPutData && (req.Flags&proto.FlagEOF) != 0 {
				inPut = false
			}
			_ = mac.conn.SetDeadline(time.Time{})
			return true
		}

		_ = ctl.SetReadDeadline(time.Now().Add(30 * time.Second))
		nextReq, err := proto.ReadFrameInto(ctl, scratch)
		if err != nil {
			abortPut()
			return false
		}
		req = nextReq
	}
}

func (b *Bridge) HandleCtl(ctl net.Conn) {
	defer ctl.Close()
	if tc, ok := ctl.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	bp := rxPool.Get().(*[]byte)
	defer rxPool.Put(bp)
	scratch := *bp

	var selectedMac *MacClient
	inSession := false

	for {
		if inSession {
			// Persistent loop: no idle deadline while waiting at the shell prompt,
			// and per-Mac txMu is released between commands so other CLI calls never block.
			_ = ctl.SetDeadline(time.Time{})
		} else {
			_ = ctl.SetReadDeadline(time.Now().Add(30 * time.Second))
		}

		req, err := proto.ReadFrameInto(ctl, scratch)
		if err != nil {
			return
		}

		switch req.Op {
		case proto.OpListMacs:
			pl, perr := proto.PackMacList(b.ListMacs())
			_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if perr != nil {
				_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, perr.Error()))
			} else if err := proto.WriteFrame(ctl, proto.Frame{Op: proto.OpListMacs, Flags: proto.FlagResp, Seq: req.Seq, Payload: pl}); err != nil {
				return
			}
			if !inSession {
				return
			}

		case proto.OpSelectMac:
			target := ""
			if len(req.Payload) > 0 {
				var perr error
				target, _, perr = proto.UnpackPStr(req.Payload, 0)
				if perr != nil {
					_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
					_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, "bad select target"))
					if !inSession {
						return
					}
					continue
				}
			}
			m, name, rerr := b.ResolveMac(target)
			_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if rerr != nil {
				_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, rerr.Error()))
				if !inSession {
					return
				}
				continue
			}
			selectedMac = m
			pl, perr := proto.PackSelectMacResp(m.id, name, m.remoteAddr)
			if perr != nil {
				_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, perr.Error()))
				return
			}
			if err := proto.WriteFrame(ctl, proto.Frame{Op: proto.OpSelectMac, Flags: proto.FlagResp, Seq: req.Seq, Payload: pl}); err != nil {
				return
			}
			// Always continue reading the follow-up command or OP_SESSION handshake.

		case proto.OpNameMac:
			target, off, perr := proto.UnpackPStr(req.Payload, 0)
			var newName string
			if perr == nil {
				newName, _, perr = proto.UnpackPStr(req.Payload, off)
			}
			_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if perr != nil {
				_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, "bad name payload"))
				if !inSession {
					return
				}
				continue
			}
			id, nerr := b.NameMac(target, newName)
			if nerr != nil {
				_ = proto.WriteFrame(ctl, proto.MakeErrorFrame(req.Op, req.Seq, -1, nerr.Error()))
			} else {
				var out [4]byte
				binary.BigEndian.PutUint32(out[0:4], id)
				if err := proto.WriteFrame(ctl, proto.Frame{Op: proto.OpNameMac, Flags: proto.FlagResp, Seq: req.Seq, Payload: out[:]}); err != nil {
					return
				}
			}
			if !inSession {
				return
			}

		case proto.OpSession:
			_ = ctl.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if err := proto.WriteFrame(ctl, proto.Frame{Op: proto.OpSession, Flags: proto.FlagResp, Seq: req.Seq}); err != nil {
				return
			}
			inSession = true

		default:
			if !b.runOneTx(ctl, scratch, selectedMac, req) {
				return
			}
			if !inSession {
				return
			}
		}
	}
}

func main() {
	macAddr := flag.String("mac", "0.0.0.0:9090", "listen address for outbound Mac OS 9 connections")
	ctlAddr := flag.String("ctl", "127.0.0.1:9091", "listen address for os9 CLI clients")
	pingInterval := flag.Duration("ping", 30*time.Second, "idle Mac health-check interval (0 to disable)")
	flag.Parse()

	macLn, err := net.Listen("tcp", *macAddr)
	if err != nil {
		log.Fatalf("listen mac %s: %v", *macAddr, err)
	}
	defer macLn.Close()

	ctlLn, err := net.Listen("tcp", *ctlAddr)
	if err != nil {
		log.Fatalf("listen ctl %s: %v", *ctlAddr, err)
	}
	defer ctlLn.Close()

	bridge := &Bridge{}
	stop := make(chan struct{})
	bridge.StartHealthCheck(*pingInterval, stop)

	go func() {
		log.Printf("[os9d] Listening for Mac OS 9 connections on %s", *macAddr)
		for {
			conn, err := macLn.Accept()
			if err != nil {
				return
			}
			m := bridge.AddMac(conn)
			go bridge.ProbeMac(m)
		}
	}()

	go func() {
		log.Printf("[os9d] Listening for CLI clients on %s", *ctlAddr)
		for {
			conn, err := ctlLn.Accept()
			if err != nil {
				return
			}
			go bridge.HandleCtl(conn)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	close(stop)
	bridge.CloseAll()
}
