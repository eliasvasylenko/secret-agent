# The PTY next to the script

> Branch `process-pty`. Last updated: 27 Nov 2026.
>
> Moves the PTY relay from the CLI broker into `command.Process`, so it is
> opened next to the script on whichever host runs it. Replaces § Target
> design and step 4 of [plan-terminal.md](plan-terminal.md). The threat
> model, the gate, and the prompt there still hold.

---

## Why move it

The broker sits in front of the backend interface. The CLI swaps its
terminals for PTY slaves and pipes, and every backend receives those. That is
right for sqlite in the CLI. Over HTTP it is a second relay: the server's
attach already opens a PTY for `tty`/`ctty` and a pipe for `r`/`w`, and
copies, so it is a broker too.

Two brokers in a row cost us:

- Two PTYs over HTTP, and the raw rule in the HTTP client to make them
  compose (`MakeRaw` on the slave, as opposed to `setRaw` on the operator).
- No path for a resize. The HTTP client holds the broker's slave, which is not
  the CLI's controlling terminal, so the CLI receives no `SIGWINCH` for it.
- Other terminals become pipes, because a second local PTY looked like extra
  machinery. The server already opens one for a `tty` attach.

Trust does not need the client-side relay. Over HTTP the server never receives
a descriptor for the operator's terminal, only bytes on a socket, so it
cannot change settings, inject, or keep the device. Locally the script is a
child, and the relay in front of it is what keeps the device away. Both cases
are "a PTY next to the script".

---

## Target design

```
CLI                         attach (HTTP only)          Process (CLI or server)
operator ctty ─ raw, ISIG ─ stream ───── conn ───── stream ─ master │ slave ─ script (ctty)
other tty     ─ raw if read ─ stream ── conn ───── stream ─ master │ slave ─ script (tty)
pipe / file   ─────────────────────────── conn ───── stream ─ pipe end │ pipe end ─ script
pipe / file   (local) ──────────────────────────────────────────────────────── script
```

Three layers, each with one job:

| Layer | Owns |
|-------|------|
| CLI | The operator's terminals: raw mode, restore (exit, second signal, `SIGTSTP`), size and `SIGWINCH`, later the prompt gate. Groups descriptors and picks modes. |
| Attach | Bytes. A `tty`/`ctty` group is a two-way stream with a mode, an initial size, and resizes. No PTYs, no pipes, no termios. |
| `command.Process` | The relay: a PTY per `tty`/`ctty` group, a pipe per `r`/`w` stream, copies, `Setctty`, drain and hang-up at exit, sizes on the master. |

The sqlite runner and the executor pass groups through. `backend.Runner`
keeps its signature.

### `FileGroup`

`File *os.File` becomes the caller's end, not the script's:

- `File` is a stream (`io.ReadWriteCloser`). An `*os.File` that is not a
  terminal is passed to the script unchanged, as today (`> out.json`,
  `< in.txt`, `/dev/null`). Anything else is copied through a PTY or pipe by
  mode. `Process` refuses an `*os.File` that is a terminal: a script never
  receives a terminal device it did not get from `Process`.
- A terminal group carries a window: the size to open the PTY at, and a
  channel of later sizes. `Process` sets each one on the master; the kernel
  then signals the script's foreground group if it is the ctty.

### `Process`

Before start, per group: open the PTY or pipe, set the size, start copies.
`Files.Tty` is the `ctty` group's slave. `ownTerminals` chowns the slaves as
today.

After `Wait`: close the script's ends, read output until `EIO`/EOF or 250 ms
(a leftover still holds it), then close the masters and pipes. This is the
broker's `shutdown`, moved.

- Output copies read the master with the polling loop (a PTY master has no
  read deadline). `Process` waits for them, bounded as above.
- Input copies are not joined. The source's owner closes it to stop the copy:
  the CLI at the end of `operate`, the server when the operation finishes.
- A dropped output stream stops the copy. The script is killed only when
  the caller's context is cancelled.

### Server

An attachment is `{fds, mode, conn}` (and a window, step 3). Claim no
longer opens a PTY or pipe. The attach handler stores the hijacked conn on
the entry before it sends the 101, so a start the client sends after the
101 includes it, and returns. Start passes the conns to the runner as group streams. `finish` and
`closeLocked` close the conns.

Before start nothing reads the conns, so a client that drops its attach while
pending is noticed at start or when the pending lease expires, not at once.

### HTTP client

Forwards each group's stream over its attach, as it does now, with no raw
mode of its own. Sends the group's initial size in the attach body. Posts
later sizes to `POST /operations/{operationId}/window` with
`{"fd":…,"rows":…,"cols":…}`. The `fd` names the attachment, since each
terminal has its own size.

### CLI

`operate` groups stdin, stdout and stderr (`GroupFiles`, with the ctty
found by `ControllingTerminal`), and opens each terminal group as a CLI
terminal stream:

- A terminal group the script reads (the ctty, or one holding fd 0) is put
  in raw mode with `ISIG` on (`setRaw`), if its descriptor is readable.
  Any other terminal is left as it is and reads as empty. The far PTY
  does echo and line editing, and `ISIG` keeps Ctrl-C a signal to the CLI,
  so Ctrl-C still cancels and never becomes a byte.
- The stream reads with the polling loop, so `Close` stops it without closing
  the operator's descriptor.
- The ctty stream watches `SIGWINCH` and `SIGTSTP`: a resize goes on the
  group's window channel; Ctrl-Z restores, stops the CLI, and re-enters raw
  mode on resume.
- `interruptContext`'s restore closes these streams, which restores the
  terminals. Drain and hang-up are no longer the CLI's job.

The prompt gate (plan-terminal step 5) wraps the ctty stream, so it holds
and pauses the same way for either backend.

A read-write non-terminal keeps an empty mode instead of failing grouping, as
the broker does today. The HTTP client still skips it.

---

## Decisions

| Question | Decision |
|----------|----------|
| Where PTYs are opened | In `Process`, on the host that runs the script. Never in the CLI or the HTTP client. |
| PTYs per operation | One per terminal group. Descriptors on one open file share it. |
| Other terminals on stdio | A PTY of their own, mode `tty`. The script sees `test -t` true. Replaces the pipe split. |
| Which source terminals the CLI changes | Any terminal group it reads: raw with `ISIG`. Write-only terminals are untouched. |
| Raw over HTTP | Set by the CLI on the operator's terminal, same as local. The HTTP client sets nothing. |
| Live resize | ctty only: it is the only terminal the CLI gets `SIGWINCH` for, and the only one whose resize signals the script. Other terminals keep their initial size. |
| Resize over HTTP | `POST /operations/{operationId}/window`, keyed by `fd`, like Docker's resize call. The attach stream stays raw bytes. |
| A terminal `*os.File` in a group | Refused by `Process`. |
| Pending attach dropped | Noticed at start or lease expiry. |

---

## Steps

Each step leaves the tests passing.

**1. `Process` opens the relay for streams.** `FileGroup.File` becomes a
stream. `Process` passes an `*os.File` through and opens a PTY or pipe for
anything else, with the drain and hang-up above. The server stops opening
PTYs and pipes and hands conns to the runner. The CLI broker is unchanged, so
locally `Process` still receives broker slaves and passes them through.
Behaviour is unchanged: local is one PTY, HTTP is still two.

Tests: server claim tests check conns and modes instead of `att.process`;
`Process` tests for a stream on `ctty` (the script has `/dev/tty`), `tty`,
`r`, `w`, a leftover hung up at exit, and output kept at exit. The HTTP
e2e tests pass unchanged.

**2. The CLI opens streams; the broker goes.** `operate` uses `GroupFiles`
and the CLI terminal streams above. `Process` refuses terminal `*os.File`s.
Over HTTP this removes the second PTY: no double echo, Ctrl-C still
cancels. `OpenBroker`, `pipeTerminal`, and `brokerState` are deleted. Sizes
wait for step 3: until then the script's PTY opens at 0x0, locally as over
HTTP.

Tests: move `broker_linux_test.go` cases to the CLI stream and `Process`
(raw with `ISIG`, restore, write-only untouched, read-write passes through).
`TestCLI_otherTtySettingsUnchanged` now expects `stdout-tty` and unchanged
settings.

**3. Sizes.** First decide how a size crosses the backend boundary: a
field on `FileGroup`, or a property of the stream. Then initial size and
`SIGWINCH` locally; over HTTP, the attach body's `window` (from
`http-client-raw`, without its client raw mode) and
`POST /operations/{operationId}/window`. The HTTP client posts on the ctty
stream's resizes.

Tests: a local resize test (`SIGWINCH` with a new size on the test PTY; the
script's `stty size` follows); `TestCLI_httpFarTerminal` from
`http-client-raw` (no echoed passphrase, `size:24 80`); a remote resize
test; the endpoint rejects a non-terminal fd, an unattached fd, and a
caller who is not the creator.

**4. Docs.** [http-api.md](http-api.md) (attach body, window endpoint,
`tty` is now sent by the CLI) and [plan-terminal.md](plan-terminal.md)
(§ Target design, step 4, Decisions, and Open questions 3 point here).

`http-client-raw` is not merged. Step 3 takes its wire field, docs, and e2e
test; its raw-mode code is superseded by step 2.

---

## Consequences

- **bash may take a `tty` stdin as `/dev/tty`** (plan-terminal Open
  questions 1). It can only happen when no group is `ctty`: with a ctty,
  `Setctty` claims the session's terminal before bash starts. Stdin from
  another pane with no ctty among stdio is the case. Accept and document.
- **Another terminal given as stdin** (`< /dev/pts/5`) is put in raw mode
  while the operation runs, and restored after. Its own shell sees raw input
  until then. The operator chose to give that terminal.
- **A CLI killed with SIGKILL** leaves every terminal it made raw, not only
  the ctty. `reset` fixes each.
- **The server gets the leftover hang-up** it lacks today: it comes with
  `Process`.

---

## References

- `internal/command/command.go`: `Process`
- `internal/command/broker_linux.go`: drain, hang-up, polling copy, signals
  (moved by steps 1 and 2)
- `internal/command/group.go`: `FileGroup`, `GroupFiles`
- `internal/server/controller.go`, `operation_entry.go`, `upgrade.go`:
  attach handler, attachments, upgrade
- `internal/client/attach.go`, `runner.go`: attach streams
- `internal/cli/cli.go`: `operate`, `interruptContext`
- Branch `http-client-raw`: attach `window` field, `TestCLI_httpFarTerminal`
