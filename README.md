# os9d

A lightweight, zero-copy remote control daemon, host bridge, and native interactive shell for **Classic Mac OS 9 (PowerPC)**.

`os9d` runs as a tiny PowerPC Classic Mac OS 9 application (`512 KB` preferred / `256 KB` minimum `SIZE` partition, zero per-request heap allocations) that connects **outbound** over TCP to a Go host bridge. Because the Mac initiates the connection, it works seamlessly behind QEMU SLIRP, NAT, or LAN firewalls without port forwarding into Mac OS 9.

## Features

- **Zero-copy binary wire protocol (v3)**: Raw 32 KB streaming chunks directly between Mac OS 9 disk/VRAM and OpenTransport TCP — no base64 encoding and zero per-request heap allocations.
- **Multi-Mac host bridge (`host/cmd/os9d`)**: Accepts connections from one or many Mac OS 9 machines concurrently, auto-probes machine/OS/RAM metadata, runs periodic idle health checks, and routes CLI commands by numeric ID, friendly alias, or IP address.
- **Native Mac OS 9 shell (`os9 shell`)**: A bash-style shell running directly inside `os9d` on Mac OS 9 (~23 KB static BSS, zero heap allocations) with 45 built-ins, pipes (`|`), redirection (`<`, `>`, `>>`), chaining (`;`, `&&`, `||`), `$VAR`/`$?`/`$PWD` expansion, globs (`*`, `?`), aliases, and remote Tab completion.
- **Fork-aware, verified file transfers**: Read and write both data and resource forks (`-rsrc`) with Classic Type/Creator preservation and unrolled Adler-32 checksum + length verification.
- **Process & ToolServer control**: List processes (`ps`), launch apps (foreground/background), bring windows to front (`select`), quit, kill, force-quit, and run MPW commands asynchronously through ToolServer (`MPSX`) without ever deadlocking the cooperative event loop.
- **VRAM screen capture & input injection**: Stream full-screen, cropped (`-rect`), or scriptable front-window (`-app`) screenshots directly from the main `GDevice` `PixMap` to PNG (1/4/8/16/32 bpp), plus cursor move, click/double-click, modifier chords, and incremental typing.
- **Atomic self-update & auto-startup**: Push a freshly built MacBinary (`os9d.bin`) with `os9 update` to atomically swap forks, relaunch, and reconnect. On launch, `os9d` also creates a Finder alias in `System Folder:Startup Items:`.

## Architecture

```mermaid
flowchart LR
    M1["Mac OS 9 #1\nos9d (PPC)"] -- "Outbound TCP :9090\nBinary Protocol v3" --> B["Host Bridge\nhost/cmd/os9d"]
    M2["Mac OS 9 #2\nos9d (PPC)"] -- "Outbound TCP :9090\nBinary Protocol v3" --> B
    C1["os9 CLI\nhost/cmd/os9"] -- "Local TCP :9091" --> B
    C2["os9 shell\nPersistent Session"] -- "Local TCP :9091" --> B
```

- **Mac daemon (`mac/`)**: Non-blocking OpenTransport TCP client (`TCP_NODELAY = 1`) with bounded connect timeouts, exponential reconnect backoff (2s–15s), a bounded cooperative burst loop (up to 64 iterations / ~50 ms before yielding to `WaitNextEvent`), and a tiny 340×148 Monaco status window.
- **Host bridge (`host/cmd/os9d`)**: Listens on `:9090` for outbound Mac OS 9 daemons and on `127.0.0.1:9091` for local `os9` CLI/shell clients. Serializes wire transactions per Mac (`MacClient.txMu`) so multiple Macs operate in parallel and idle shell sessions never block other CLI calls.
- **Host CLI (`host/cmd/os9`)**: Single binary providing one-shot commands, MacBinary self-updates, PNG screenshot encoding, and a raw-TTY line editor (history + Tab completion) for `os9 shell`.

## Repository Layout

```text
.
├── PROTOCOL.md             # Wire protocol v3 specification (frames, flags, opcodes, errors)
├── host/
│   ├── go.mod              # Go module (os9host, Go 1.24+)
│   ├── proto/              # Wire framing, Adler-32, Pascal strings, FourCC, Mac list codecs + tests
│   └── cmd/
│       ├── os9d/           # Multi-Mac TCP host bridge + unit tests
│       └── os9/            # CLI client & thin interactive shell frontend
└── mac/
    ├── CMakeLists.txt      # Retro68 PowerPC CMake build (-mcpu=750 -O3, -Os for shell.c)
    ├── os9d.r              # PowerPC cfrg & SIZE resources (512 KB preferred / 256 KB min)
    └── src/
        ├── main.c          # Cooperative event loop, zero-copy RX/TX pump, config, startup alias
        ├── config.h        # Network defaults, loop tuning, buffer & slot constants
        ├── proto.h         # Wire opcodes, flags, error codes, big-endian helpers
        ├── transport_ot.c  # Non-blocking OpenTransport TCP client + backoff state machine
        ├── ui.c            # Minimal 340x148 status/log window
        ├── handlers_core.c # PING, INFO, REBOOT, SHUTDOWN, SELF_UPDATE
        ├── handlers_fs.c   # Zero-copy STAT, LS, GET, PUT, MKDIR, RM, MV, CP, LOCK, TOUCH, CHTYPE, DF
        ├── handlers_proc.c # PS, LAUNCH, QUIT, KILL, SELECT, FORCEQUIT
        ├── handlers_exec.c # Async ToolServer ('MPSX') DoScript & window bounds Apple Events
        ├── handlers_input.c# Low-memory cursor/KeyMap + PPostEvent input injection
        ├── handlers_screen.c # Zero-RAM VRAM scanline streaming screenshot handler
        └── shell.c         # Native bash-style Mac OS 9 shell & completion engine
```

## Building

### 1. Host Bridge & CLI (Go 1.24+)

```bash
cd host
go test ./...
go build -o bin/os9d ./cmd/os9d
go build -o bin/os9  ./cmd/os9
```

### 2. Mac OS 9 PowerPC Daemon (Retro68)

Requires a [Retro68](https://github.com/autc04/Retro68) PowerPC toolchain (`retroppc.toolchain.cmake`) configured with **Apple Universal Interfaces 3.x** (not the default open-source Multiversal Interfaces):

> **Important (OpenTransport / Universal Interfaces requirement):** `os9d` uses Classic Mac OS OpenTransport (`OpenTransport.h`, `OpenTptInternet.h`) and links against Apple's PowerPC OpenTransport libraries (`OpenTransportAppPPC`, `OpenTptInetPPC`, `OpenTransportLib`, `OpenTptInternetLib`, `OpenTransportUtilLib`). Retro68's bundled open-source Multiversal Interfaces do **not** include OpenTransport. Before building, install Apple's Universal Interfaces (e.g. from Apple's MPW 3.5 Golden Master image `MPW-GM.img.bin`, available from the Internet Archive, Macintosh Garden, or Macintosh Repository) into Retro68's `InterfacesAndLibraries` directory and link Universal Interfaces.

```bash
cmake -S mac -B mac/build-ppc \
  -DCMAKE_TOOLCHAIN_FILE=/path/to/Retro68-build/toolchain/powerpc-apple-macos/cmake/retroppc.toolchain.cmake
cmake --build mac/build-ppc
```

This builds `mac/build-ppc/os9d.bin` (MacBinary, ready for `os9 update`), `os9d.APPL`, and `os9d.dsk` (800 KB HFS disk image).

## Mac OS 9 Setup & Configuration

1. Copy the built `os9d` application to a folder on Mac OS 9 (for example `untitled:os9d:`).
2. Optionally create a plain-text file named `os9d.conf` in the **same folder** as `os9d`:

```ini
host=10.0.2.2
port=9090
```

If `os9d.conf` is absent, `os9d` defaults to `10.0.2.2:9090` (standard QEMU SLIRP host gateway).

3. Launch `os9d`. On startup it:
   - Opens a compact `os9d` status window showing connection state and recent operations (close the window or press `Cmd-Q` to quit).
   - Removes any leftover `os9d.old` binary from a previous self-update.
   - Creates a Finder alias in `System Folder:Startup Items:` so it starts automatically on boot.

## Running the Host Bridge

```bash
./host/bin/os9d -mac 0.0.0.0:9090 -ctl 127.0.0.1:9091 -ping 30s
```

Flags:
- `-mac` (default `0.0.0.0:9090`): TCP listen address for outbound Mac OS 9 daemon connections.
- `-ctl` (default `127.0.0.1:9091`): TCP listen address for `os9` CLI clients.
- `-ping` (default `30s`): Periodic idle Mac health-check interval (`0` to disable).

## CLI Usage (`os9`)

Global flags (must precede the subcommand):
- `-addr 127.0.0.1:9091`: Host bridge control address.
- `-mac <id|name|addr>`: Target Mac selector (defaults to the `OS9_MAC` environment variable; optional when only one Mac is connected).

### Multi-Mac Management

```bash
os9 macs                         # List connected Macs (ID, alias, IP, machine, OS, RAM, uptime)
os9 name 1 g4-tower              # Assign a friendly alias to Mac #1
os9 -mac g4-tower info           # Target a specific Mac by alias, ID, IP, or IP:port
OS9_MAC=g4-tower os9 ps          # Target via environment variable
```

### Interactive Shell

```bash
os9 shell                        # Open persistent interactive Mac OS 9 shell (with Tab completion)
os9 shell -c "ls -l && df -h"    # Run a single shell command line and exit with its status
os9 shell -timeout 120           # Override per-command timeout in seconds (default 60)
```

### Diagnostics

```bash
os9 ping                         # Measure single round-trip latency
os9 bench -n 50                  # Latency distribution (min / avg / p50 / p99 / max)
os9 info                         # Machine type, OS version, protocol version, RAM, uptime
```

### Filesystem (Classic HFS `:`-separated paths)

```bash
os9 ls                           # List mounted volumes
os9 ls "MacOS9:System Folder:"   # List directory contents (type/creator, data & rsrc sizes)
os9 stat "MacOS9:os9d:os9d.conf" # File/folder metadata and fork sizes
os9 get [-rsrc] [-nochecksum] <remote> <local>
os9 put [-rsrc] [-nochecksum] [-type TEXT] [-creator ttxt] <local> <remote>
os9 mkdir <path>
os9 rm <path>
os9 mv <src> <dst>
```

### Process & ToolServer Execution

```bash
os9 ps                           # List running processes (PSN, sig/type, partition, name)
os9 launch [-bg] <path>          # Launch an application (foreground or background)
os9 select <hi:lo | sig | name>  # Bring an application to the front
os9 quit <hi:lo | 4-char-sig>    # Send kAEQuitApplication
os9 kill <hi:lo>                 # Best-effort KillProcess / quit fallback
os9 forcequit <hi:lo | sig | name> # Front app + Cmd-Opt-Esc + Force Quit confirmation
os9 exec [-timeout 60] "<mpw>"   # Execute an MPW command via ToolServer ('MPSX')
```

### Input Injection & Screen Capture

```bash
os9 move <x> <y>
os9 click [-double] [-mods cmd,shift,opt,ctrl] <x> <y>
os9 key [-mods cmd,shift,opt,ctrl] <name | char | 0xVK>
os9 type <text>                  # Type up to 255 bytes incrementally via event loop
os9 shot <out.png>               # Full-screen PNG capture directly from VRAM
os9 shot -rect x,y,w,h <out.png> # Cropped screen capture
os9 shot -app "Finder" <out.png> # Capture front window of a scriptable app
```

Supported named keys for `os9 key`: `return`/`enter`, `tab`, `space`, `delete`/`backspace`, `esc`/`escape`, `left`, `right`, `up`, `down`, single ASCII characters, or hex virtual keycodes (`0x..`).

### Self-Update & Power

```bash
os9 update mac/build-ppc/os9d.bin [remote_folder]
os9 reboot
os9 shutdown
```

`os9 update` extracts the data and resource forks from a MacBinary file, uploads them to `<remote_folder>os9d.new` (default `untitled:os9d:`), triggers `OP_SELF_UPDATE` to atomically swap `os9d` → `os9d.old` and `os9d.new` → `os9d`, relaunches the daemon, waits for reconnection, and preserves any host-side alias.

## Native Mac OS 9 Shell (`os9 shell`)

All shell parsing, path resolution, globbing, piping, redirection, and Tab completion execute natively on Mac OS 9 in `mac/src/shell.c`:

- **Syntax**: Single/double quotes, backslash escapes, `$VAR` / `${VAR}` / `$?` / `$PWD`, command lists (`;`, `&&`, `||`), pipelines (`|`, up to 4 stages with 8 KB buffers), I/O redirection (`<`, `>`, `>>`), and `*`/`?` wildcards.
- **Built-ins (45)**:
  - Files & directories: `ls`, `ll`, `cd`, `pwd`, `stat`, `cat`, `head`, `tail`, `hexdump`, `grep`, `wc`, `find`, `mkdir`, `rm`, `cp`, `mv`, `touch`, `chmod`, `settype`, `df`
  - Environment & shell: `echo`, `env`, `export`, `unset`, `alias`, `unalias`, `true`, `false`, `clear`, `help`, `exit`
  - Processes & system: `ps`, `launch`, `open`, `select`, `quit`, `exec`, `mpw`, `info`, `free`, `uname`, `uptime`, `date`, `reboot`, `shutdown`
- **Line editing**: On macOS/BSD TTYs, `os9 shell` runs in raw mode with command history (up to 200 entries), cursor movement, and remote Tab completion (`OP_SHELL_COMPLETE`). Non-TTY stdin runs line-by-line for scripting.

## Wire Protocol

See [PROTOCOL.md](PROTOCOL.md) for the complete binary wire specification (frame layout, flags, opcodes, streaming semantics, and error codes).

## CI & Automated Releases

Pushing to `main` runs [.github/workflows/release.yml](.github/workflows/release.yml), which:
1. Runs `go vet ./...` and `go test -race ./...` in `host/`.
2. Cross-compiles stripped `os9d` and `os9` host binaries for `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, and `windows/amd64`.
3. Builds the PowerPC Mac OS 9 daemon (`os9d.bin` and `os9d.dsk`) inside the official `ghcr.io/autc04/retro68` container after fetching and caching Apple's `MPW-GM.img.bin` Universal Interfaces image from the Internet Archive (overrideable via the `UNIVERSAL_INTERFACES_URL` repository variable).
4. Publishes a GitHub Release tagged `vYYYY.MM.DD-<run_number>` with auto-generated release notes, all host platform archives, `os9d.bin`, `os9d.dsk`, and `SHA256SUMS.txt`.

## License

Licensed under the **MIT + No Capture License (MITNC-1.1)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). See [LICENSE](LICENSE) for the full text.


