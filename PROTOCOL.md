# os9d Binary Wire Protocol (v3)

A minimal, zero-copy binary protocol designed for a lightweight PowerPC Mac OS 9 daemon (`os9d`) that connects **out** to a Go host listener (`host/cmd/os9d`) over TCP (NAT/SLIRP friendly).

## Design Goals

- **Tiny fixed RAM footprint**: Zero per-request heap allocations on Mac OS 9. Static 32 KB zero-copy TX/RX buffers + 16 KB EXEC buffer + ~23 KB native shell BSS (~105 KB BSS total) plus a minimal 340×148 status window. `SIZE` partition: **512 KB preferred / 256 KB minimum**.
- **Raw binary streaming**: No base64 encoding. 32 KB chunks streamed directly between disk/VRAM and TCP (`FSRead` / scanlines into `gTxBuf+8`, `FSWrite` directly from `gRxBuf+8`).
- **End-to-end integrity**: Unrolled deferred-modulo **Adler-32** checksums + enforced `expected_len` check on `PUT`.
- **Deadlock-free & stall-proof**:
  - OpenTransport endpoint runs in **non-blocking** mode (`OTSetNonBlocking`) with `TCP_NODELAY = 1`.
  - Bounded cooperative burst loop (64 iters / 3 ticks ≈ 50 ms) minimizes `WaitNextEvent` overhead while staying responsive to Finder/ToolServer.
  - `OP_PUT_ABORT` + 30 s inactivity timeout reclaims stalled uploads automatically.
  - No `kAEWaitReply` Apple Events. `EXEC` and `WINBOUNDS` use `kAEQueueReply` and correlate replies by `returnID` with a bounded timeout.

## Frame Format

All multi-byte integers are **big-endian** (network byte order, native on PowerPC).

```
Offset  Size  Field   Description
0       4     len     Payload length in bytes (0 .. 32768)
4       1     op      Opcode (see table below)
5       1     flags   Bitmask (see flags below)
6       2     seq     Sequence ID (echoed on replies for correlation)
8       len   data    Raw payload bytes
```

Total header size: **8 bytes**. Maximum payload size: **32768 bytes**.

### Flags

| Bit | Name | Meaning |
|-----|------|---------|
| `0x01` | `FLAG_RESP` | Frame is a daemon-to-host response |
| `0x02` | `FLAG_ERR` | Error response (payload is `int32_be errcode` + optional message) |
| `0x04` | `FLAG_MORE` | More frames follow for this `seq` (streaming `LS`, `GET`, `EXEC`) |
| `0x08` | `FLAG_EOF` | Final frame of a multi-frame transfer |
| `0x10` | `FLAG_RSRC` | Target the **resource fork** instead of the data fork (`GET`/`PUT`) |
| `0x20` | `FLAG_CHECKSUM` | Carries/requests Adler-32 checksum (`GET` trailer / `PUT` ACK) |
| `0x40` | `FLAG_APPEND` | Append to existing fork on `OP_PUT_BEGIN` instead of truncating (`>>`) |

## Opcodes

### Core
| Op | Name | Request Payload | Response Payload |
|----|------|-----------------|------------------|
| `0x01` | `OP_PING` | optional opaque bytes | echoed bytes |
| `0x02` | `OP_INFO` | empty | `u32 proto_ver`, `u32 sys_ver`, `u32 ram_free`, `u32 ram_total`, `u32 uptime_s`, `u16 max_payload`, `u16 flags`, `pstr machine` |
| `0x03` | `OP_REBOOT` | empty | empty ack, then Finder restart AE |
| `0x04` | `OP_SHUTDOWN` | empty | empty ack, then Finder shutdown AE |
| `0x05` | `OP_SELF_UPDATE` | `pstr new_filename` (in app folder) | empty ack, atomic rename `os9d`→`os9d.old` & new→`os9d`, relaunch, exit |
| `0x06` | `OP_SESSION` | empty (bridge-local only; never sent to Mac) | empty ack; keeps control socket open for persistent `os9 shell` |
| `0x07` | `OP_LIST_MACS` | empty (bridge-local only; never sent to Mac) | `u16 count`, then `count` × `[u32 id][u32 os_ver][u32 ram_total][u64 connected_unix][u8 flags][pstr name][pstr remote_addr][pstr machine]` |
| `0x08` | `OP_SELECT_MAC` | optional `pstr target` (bridge-local only; never sent to Mac) | `u32 id`, `pstr name`, `pstr remote_addr`; binds control socket to the matching Mac (`id`, alias, `ip`, or `ip:port`) |
| `0x09` | `OP_NAME_MAC` | `pstr target`, `pstr alias` (bridge-local only; never sent to Mac) | `u32 id`; assigns (or clears when empty) a host-side alias for a connected Mac |

### Filesystem (Classic HFS paths, `:`-separated, e.g. `MacOS9:System Folder:`)
| Op | Name | Request Payload | Response Payload |
|----|------|-----------------|------------------|
| `0x10` | `OP_STAT` | `pstr path` | `u8 is_dir`, `u8 locked`, `u16 reserved`, `u32 data_len`, `u32 rsrc_len`, `u32 ctime`, `u32 mtime`, `4B type`, `4B creator` |
| `0x11` | `OP_LS` | `pstr path` (empty = list volumes) | 0+ `FLAG_MORE` frames of packed entries: `[u8 is_dir][u32 data_len][u32 rsrc_len][4B type][4B creator][u8 name_len][name]`, terminated by `FLAG_EOF` |
| `0x12` | `OP_GET` | `pstr path` (+ `FLAG_RSRC`, `FLAG_CHECKSUM` optional) | `FLAG_MORE` raw chunk frames, terminated by `FLAG_EOF` (or 4-byte `FLAG_EOF \| FLAG_CHECKSUM` Adler-32 trailer when requested) |
| `0x13` | `OP_PUT_BEGIN` | `u32 expected_len`, `4B type`, `4B creator`, `pstr path` (+ `FLAG_RSRC`, `FLAG_CHECKSUM`, `FLAG_APPEND` optional) | empty ack (`OP_PUT_BEGIN \| FLAG_RESP`) |
| `0x14` | `OP_PUT_DATA` | raw bytes (+ `FLAG_EOF` on last chunk) | ack only on `FLAG_EOF` (`u32 bytes_written`, `u32 adler32`, `FLAG_CHECKSUM`) |
| `0x15` | `OP_MKDIR` | `pstr path` | empty ack |
| `0x16` | `OP_RM` | `pstr path` | empty ack |
| `0x17` | `OP_MV` | `pstr src`, `pstr dst` | empty ack |
| `0x18` | `OP_PUT_ABORT` | empty | empty ack (closes active `PUT` handle) |
| `0x19` | `OP_CP` | `pstr src`, `pstr dst` | empty ack (incremental fork-preserving copy: data + rsrc + type/creator) |
| `0x1A` | `OP_LOCK` | `u8 locked` (`0`/`1`), `pstr path` | empty ack (`FSpSetFLock` / `FSpRstFLock`) |
| `0x1B` | `OP_TOUCH` | `pstr path` | empty ack (create empty `TEXT`/`ttxt` file or update modification time) |
| `0x1C` | `OP_CHTYPE` | `4B type`, `4B creator`, `pstr path` | empty ack (`FSpGetFInfo` + `FSpSetFInfo`) |
| `0x1D` | `OP_DF` | empty | `u16 count`, then `count` × `[u64 total][u64 free][u8 name_len][name]` |

`pstr` on the wire is `u8 len` followed by `len` bytes (max 255).

### Process & Command Execution
| Op | Name | Request Payload | Response Payload |
|----|------|-----------------|------------------|
| `0x20` | `OP_PS` | empty | `u16 count`, then `count` × `[u32 psn_hi][u32 psn_lo][4B sig][4B type][u32 size][u32 free][u8 name_len][name]` |
| `0x21` | `OP_LAUNCH` | `u8 flags` (`1`=bg), `pstr path` | `u32 psn_hi`, `u32 psn_lo` |
| `0x22` | `OP_QUIT` | `u32 psn_hi`, `u32 psn_lo` (or `0,0` + `4B sig`) | empty ack (sends `kAEQuitApplication`) |
| `0x23` | `OP_KILL` | `u32 psn_hi`, `u32 psn_lo` | empty ack (best-effort `KillProcess` / quit fallback) |
| `0x24` | `OP_EXEC` | `u16 timeout_s`, `u16 len`, `len` bytes MPW command | async reply: `i32 status`, `u32 stdout_len`, `u32 stderr_len`, `stdout`, `stderr` (may be chunked if large) |
| `0x25` | `OP_SELECT` | `u32 psn_hi`, `u32 psn_lo` (or `0,0` + `4B sig`, or `0,0,0` + `pstr name`) | `u32 psn_hi`, `u32 psn_lo` (brings app to front via `SetFrontProcess`) |
| `0x26` | `OP_FORCEQUIT` | `u32 psn_hi`, `u32 psn_lo` (or `0,0` + `4B sig`, or `0,0,0` + `pstr name`) | empty ack (`SetFrontProcess` + `Cmd-Opt-Esc` + Force Quit dialog click) |

### Input Injection (low-memory globals + `PPostEvent`)
| Op | Name | Request Payload | Response Payload |
|----|------|-----------------|------------------|
| `0x30` | `OP_MOVE` | `i16 x`, `i16 y` | empty ack |
| `0x31` | `OP_CLICK` | `i16 x`, `i16 y`, `u8 count`, `u8 mods` (`1=cmd,2=shift,4=opt,8=ctrl`) | empty ack |
| `0x32` | `OP_KEY` | `u8 keycode`, `u8 char`, `u8 mods`, `u8 reserved` | empty ack |
| `0x33` | `OP_TYPE` | `u16 len`, `len` bytes (max 255) | empty ack (typed incrementally via event loop) |

### Screen Capture (zero extra RAM, streams directly from VRAM)
| Op | Name | Request Payload | Response Payload |
|----|------|-----------------|------------------|
| `0x40` | `OP_SCREENSHOT` | optional `u16 x, u16 y, u16 w, u16 h` (`w==0\|\|h==0` = full screen) | Header frame (`u16 w, u16 h, u16 rowBytes, u16 bpp, u16 flags, u16 clutCount` + optional `clutCount` × 6-byte 16-bit RGB CLUT), then `FLAG_MORE`/`FLAG_EOF` raw scanline chunks |
| `0x41` | `OP_WINBOUNDS` | `u32 psn_hi`, `u32 psn_lo` (or `0,0` + `4B sig`, or `0,0,0` + `pstr name`) | `i16 x, i16 y, i16 w, i16 h` (async `'core'/'getd'` `'pbnd'` of `window 1`) |

### Native Mac OS 9 Shell (runs entirely on Mac OS 9; Go client is a thin terminal)
| Op | Name | Request Payload | Response Payload |
|----|------|-----------------|------------------|
| `0x50` | `OP_SHELL_EXEC` | `u16 timeout_s`, `u16 len`, `len` bytes command line (empty = fetch cwd) | 0+ `FLAG_MORE` frames of `[u8 stream (1=out,2=err)][bytes]`, terminated by `FLAG_EOF` frame `[i32 exit_code][u8 cwd_len][cwd]` |
| `0x51` | `OP_SHELL_COMPLETE` | `u16 len`, `len` bytes current line (or partial token) | `[u8 replace_len]` + newline-separated completion candidates |

### Error Codes (payload of `FLAG_ERR`)
| Code | Name | Meaning |
|------|------|---------|
| `-1` | `ERR_BAD_FRAME` | Malformed request or payload length |
| `-2` | `ERR_UNKNOWN_OP` | Unsupported opcode |
| `-3` | `ERR_BUSY` | Transfer slot already active |
| `-4` | `ERR_TIMEOUT` | Async operation timed out |
| `-5` | `ERR_TOO_LARGE` | Command/path/buffer limit exceeded |
| `-6` | `ERR_NO_TOOLSERVER` | ToolServer (`MPSX`) not running |
| `-7` | `ERR_LEN_MISMATCH` | `PUT` received byte count != `expected_len` |
| `-8` | `ERR_CHECKSUM` | Adler-32 checksum mismatch |
| `< -10` | Mac `OSErr` | Direct Classic Mac OS error code (e.g. `-43` fnfErr, `-48` dupFNErr) |

## Configuration on Mac OS 9

On launch, `os9d` looks for a plain-text file `os9d.conf` in the same folder as the app:

```
host=10.0.2.2
port=9090
```

Defaults if missing: `10.0.2.2:9090` (standard QEMU SLIRP host gateway).
