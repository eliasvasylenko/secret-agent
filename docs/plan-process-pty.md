# The PTY next to the script

> Branch `process-pty`. Last updated: 30 Nov 2026.
>
> Steps 1 to 4 are in the tree.
>
> Moves the PTY relay from the CLI broker into `command.Process`, so it is
> opened next to the script on whichever host runs it. Replaces the broker
> design in [plan-terminal.md](plan-terminal.md). The threat model, the gate,
> and the prompt there still hold.

---

## Why it moved

The CLI used to sit a broker in front of every backend: it swapped the operator's terminals for a PTY slave and pipes, and the server opened a second PTY for a `tty` or `ctty` attach. Two relays in a row meant two PTYs over HTTP, a raw-mode rule in the HTTP client so they would compose, no `SIGWINCH` for the operator's terminal (the client held the broker's slave, which was not the CLI's controlling terminal), and other terminals turned into pipes. The server never receives the operator's terminal device, only bytes, so the trust boundary does not need a client-side PTY. The relay now sits in `command.Process`, next to the script, on whichever host runs it.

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
- A terminal group carries `Window`, the terminal's size as it changes.
  `Get` returns the size and a channel that is closed when it changes;
  `Set` replaces both. `Process` opens the PTY at the size it gets, then
  sets each later one on the master with `TIOCSWINSZ` until the relay
  closes. A reader that wakes after several changes gets only the newest,
  and `Set` never blocks. See § Window size.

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

An attachment is `{fds, mode, conn, window}`; `window` is nil for a pipe.
A posted window sets it, before or after start: `Process` opens the PTY
at whatever size it holds then. Claim no
longer opens a PTY or pipe. The attach handler stores the hijacked conn on
the entry before it sends the 101, so a start the client sends after the
101 includes it, and returns. Start passes the conns to the runner as group streams. `finish` and
`closeLocked` close the conns.

Before start nothing reads the conns, so a client that drops its attach while
pending is noticed at start or when the pending lease expires, not at once.

### HTTP client

Forwards each group's stream over its attach, as it does now, with no raw
mode of its own. Sends the size from the group's `Window` in the attach
body, and keeps the channel it came with, so a change made before start
is posted rather than lost. Posts later sizes to
`POST /operations/{operationId}/window` with `{"fd":…,"rows":…,"cols":…}`
from start until the operation ends. The `fd` names the attachment, since
each terminal has its own size. A size that fails to post is dropped; the
next resize sends the current one.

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
- Every terminal group carries the size read from its terminal. The CLI
  watches `SIGWINCH` while a group holds its controlling terminal, and
  `SIGTSTP` while a terminal is raw. Ctrl-Z restores, stops the CLI, and
  re-enters raw mode on resume. After either signal the controlling
  terminal's size is read again and set on its group's `Window`.
- `interruptContext`'s restore closes these streams, which restores the
  terminals. Drain and hang-up are no longer the CLI's job.

The prompt gate (plan-terminal step 5) wraps the ctty stream, so it holds
and pauses the same way for either backend.

A read-write non-terminal keeps an empty mode instead of failing grouping.
The HTTP client still skips it.

### Window size

A window size is two integers on the terminal (`TIOCGWINSZ` / `TIOCSWINSZ`).
`SIGWINCH` does not carry them. The kernel delivers that signal to the
foreground process group of the session whose controlling terminal changed
size, and the process then reads the size from the terminal.

The CLI runs in the operator's session, so it receives `SIGWINCH` for the
operator's controlling terminal only. Another terminal (`> /dev/pts/5`, a
different pane) belongs to that pane's session. Resizing it signals that
session, not the CLI. The CLI holds a descriptor and can read the size at
any time, which is how every terminal gets its size when its PTY is opened.
Nothing tells the CLI that the other terminal changed afterwards, so that
PTY keeps its opening size.

Setting the size on the script's PTY master updates what the script reads
back. The kernel sends the script `SIGWINCH` only when that PTY is the
script's controlling terminal. A `tty` PTY changes size without a signal
unless the script has adopted it as its controlling terminal (bash may do
this when no group is `ctty` and the terminal is on stdin). Copying the size
is the whole job. Forwarding `SIGWINCH`, or signals in general, does not
carry the numbers, and the CLI does not receive the signal for any terminal
but its own controlling one. `SIGINT` and `SIGTSTP` stay with the CLI: Ctrl-C
cancels, Ctrl-Z suspends.

So nothing forwards a signal. Every terminal PTY opens at its terminal's
size, and the controlling terminal's PTY follows each `SIGWINCH` the CLI
receives, locally and over HTTP.

---

## Decisions

| Question | Decision |
|----------|----------|
| Where PTYs are opened | In `Process`, on the host that runs the script. Never in the CLI or the HTTP client. |
| PTYs per operation | One per terminal group. Descriptors on one open file share it. |
| Other terminals on stdio | A PTY of their own, mode `tty`. The script sees `test -t` true. Replaces the pipe split. |
| Which source terminals the CLI changes | Any terminal group it reads: raw with `ISIG`. Write-only terminals are untouched. |
| Raw over HTTP | Set by the CLI on the operator's terminal, same as local. The HTTP client sets nothing. |
| Live resize | The controlling terminal only. See § Window size. Other terminals keep the size they had when the PTY was opened. |
| Resize over HTTP | `POST /operations/{operationId}/window`, keyed by `fd`, like Docker's resize call. The attach stream stays raw bytes. |
| How a size crosses the backend boundary | Fields on `FileGroup`, so `Process` reads it the same way from the CLI and from an attachment. |
| A terminal `*os.File` in a group | Refused by `Process`. |
| Pending attach dropped | Noticed at start or lease expiry. |

---

## Steps

Each step leaves the tests passing.

**1. Done. `Process` opens the relay for streams.** `FileGroup.File` becomes a
stream. `Process` passes an `*os.File` through and opens a PTY or pipe for
anything else, with the drain and hang-up above. The server stops opening
PTYs and pipes and hands conns to the runner. The CLI broker is unchanged, so
locally `Process` still receives broker slaves and passes them through.
Behaviour is unchanged: local is one PTY, HTTP is still two.

Tests: server claim tests check conns and modes instead of `att.process`;
`Process` tests for a stream on `ctty` (the script has `/dev/tty`), `tty`,
`r`, `w`, a leftover hung up at exit, and output kept at exit. The HTTP
e2e tests pass unchanged.

**2. Done. The CLI opens streams; the broker goes.** `operate` uses `GroupFiles`
and the CLI terminal streams above. `Process` refuses terminal `*os.File`s.
Over HTTP this removes the second PTY: no double echo, Ctrl-C still
cancels. `OpenBroker`, `pipeTerminal`, and `brokerState` are deleted. Sizes
waited for step 3.

Tests: move `broker_linux_test.go` cases to the CLI stream and `Process`
(raw with `ISIG`, restore, write-only untouched, read-write passes through).
`TestCLI_otherTtySettingsUnchanged` now expects `stdout-tty` and unchanged
settings.

**3. Done. Sizes.** `FileGroup` carries a terminal's `Window`. The CLI
reads each terminal's size and follows `SIGWINCH` on the controlling one.
Over HTTP, the attach body carries `window`, and the HTTP client posts later
sizes to `POST /operations/{operationId}/window`.

Tests: `Window.Set` wakes every reader and `Get` returns the newest size;
`Process` opens a PTY at the group's window, and a later size signals a
script trapping `WINCH`; `OpenTerminals` reads a terminal's size; the
attach records its window; a pending window changes the opening size and a
started one wakes the run; the endpoint rejects a
pipe, an unattached fd, another creator's operation, and an unknown one;
`TestCLI_httpFarTerminal` from `http-client-raw` (no echoed passphrase,
`size:24 80`); `TestCLI_resizeReachesTheScript` locally and over HTTP.

**4. Done. Docs.** [http-api.md](http-api.md) and
[plan-terminal.md](plan-terminal.md) describe the relay, `tty` sent by the
CLI, the attach `window` field, and the window endpoint.

`http-client-raw` is not merged. Step 3 took its wire field and e2e test;
its raw-mode code is superseded by step 2.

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

- `internal/command/command.go`, `relay_linux.go`: `Process`, the relay
- `internal/command/terminals_linux.go`: CLI terminal streams, `SIGTSTP`,
  `SIGWINCH`
- `internal/command/group.go`: `FileGroup`, `Size`, `Window`, `GroupFiles`
- `internal/server/controller.go`, `operation_entry.go`, `operations.go`,
  `upgrade.go`: attach handler, attachments, upgrade
- `internal/client/attach.go`, `runner.go`: attach streams
- `internal/cli/cli.go`: `operate`, `interruptContext`