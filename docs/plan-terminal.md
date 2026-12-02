# Terminals, PTYs, and the approval prompt

> Steps 1–3 shipped on `tty-terminal` and are on main. The relay now lives in
> `command.Process` on `process-pty`; that design, including window size, is
> [plan-process-pty.md](plan-process-pty.md). This file keeps the threat model,
> the checks, and the prompt. Last updated: 30 Nov 2026.
>
> How a secret script gets a terminal, how the operator's own terminal is kept
> away from the script and from servers, and where an approval prompt fits.
> *What* a proposal is, and when one is needed, is
> [plan-federation.md](plan-federation.md).

---

## The problem in one paragraph

Today the local CLI gives the script the operator's own terminal: the same
device as its stdin/stdout/stderr, and it asks for that device to become the
script's controlling terminal too. That is unsafe, because the script can
reconfigure the operator's terminal, read keys meant for someone else, and
(as root) inject keystrokes. It is also broken for an unprivileged CLI: the
kernel refuses to hand a terminal owned by one session to another, so the
request fails with `EPERM`. A root CLI would instead *steal* the terminal
from the operator's shell (Go's `Setctty` passes the kernel's steal flag).
And Ctrl-C reaches the script directly while cancelling does not kill its
children. The fix: put the script on its **own** pseudo terminal (PTY), keep
the operator's terminal with the CLI, and copy bytes between the two. `ssh`,
`sudo` (`use_pty`), `script(1)`, and `systemd-run --pty` all do this.

---

## Terms

These get confused, and the design depends on keeping them apart.

| Term | Meaning |
|------|---------|
| Terminal fd | Any descriptor on a terminal device. `test -t 0` asks only this. Holding one lets you read, write, and change its settings (`stty`). |
| Controlling terminal (ctty) | The one terminal a session owns. `/dev/tty` opens it. Ctrl-C/Ctrl-Z on it signal that session's foreground group. A terminal belongs to at most one session. |
| PTY | A pair: the *slave* behaves like a terminal for the script; the *master* is held by whoever forwards it. Closing the master hangs up everything still holding the slave. |
| Device access vs byte stream | Holding the operator's terminal fd gives *device* access (settings, flushes, maybe injection). Copying bytes to and from it only lets the other side send and receive *text*, but text includes escape sequences. Both matter; they are defended differently. |

---

## What we checked (Linux, this repo's tests and probes)

| Fact | Consequence |
|------|-------------|
| `Setctty` on a terminal another session owns fails with `EPERM` unless the caller is root. Go passes the steal flag (`TIOCSCTTY` arg 1). | An unprivileged local run that marks the operator's terminal as ctty cannot work once the script has its own session. A root CLI would take the terminal away from the operator's shell. |
| A script in its own session that holds the operator's terminal as fd 0 cannot open `/dev/tty`. | `Setsid` alone hides `/dev/tty`. |
| That script **can** run `stty -echo` on fd 0, and it changes the operator's terminal. | `Setsid` does not protect the operator's terminal settings. Flushing input and reading the operator's keys work the same way. |
| Keystroke injection (`TIOCSTI`) needs the terminal to be the caller's ctty, or `CAP_SYS_ADMIN`. Linux 6.2+ can disable it except for `CAP_SYS_ADMIN` (`dev.tty.legacy_tiocsti=0`, set on this host). | `Setsid` blocks injection for unprivileged scripts. **Root scripts can still inject into any terminal fd they hold**, and secret scripts often run as root. (Kernel rule; the injection probe itself did not report, so this is not demonstrated here.) |
| A background process the script leaves behind keeps any fd it inherited, forever. | With the operator's terminal passed directly, a leftover can write to it, or change it, after the operation ends. With a PTY, closing the master revokes it. |
| `bash` started as a session leader with an **unowned** terminal on stdin makes it its ctty at startup (`cat` does not). | `tty` on stdin is not a promise that `/dev/tty` stays closed. Accepted and written in [http-api.md](http-api.md). It cannot happen to the operator's terminal, which another session already owns. It can happen to a PTY the process host created, and only when no group is `ctty`. |
| HTTP attach sends bytes, never descriptors. `command.Process` opens the PTY for `tty`/`ctty` on the host that runs the script. | Neither a remote server nor the script ever holds the operator's terminal device. |
| The CLI puts a terminal the script reads into raw mode with `ISIG` on, and the script's PTY does echo and line editing. | One PTY, locally and over HTTP. The HTTP client sets no terminal mode of its own. |
| A size is two integers on the terminal. `SIGWINCH` reaches only the foreground group of the session whose controlling terminal changed size. | The script's PTY opens at its terminal's size and follows the operator's controlling terminal. Setting the size on the master is what signals the script. See [plan-process-pty.md](plan-process-pty.md) § Window size. |

---

## Before tty-terminal

The baseline those steps started from. The server-opened PTY in this list
later moved into `command.Process`.

Shipped then; do not redo:

- Operation-first attach: create → attach → start. One attach per open file,
  `{"fds":[…],"mode":"r"|"w"|"tty"|"ctty"}`.
- Server opens a PTY for `tty`/`ctty` and installs `ctty` as the script's
  controlling terminal (`internal/server/attach.go`, `operation_entry.go`).
- `command.Files` with `Tty` (descriptor to install as ctty, or `NoTty`).
  `Process` does `Setsid` + `Setctty` only when `Tty` is set.
- HTTP client groups local files into attaches and marks the `Files.Tty` group
  `ctty` (`internal/client/attach.go`).
- `Proposer` exists as a callback on `Runner.Run`. Nothing calls it; CLI and
  server pass `noopProposer`.

Wrong then:

- Linux `Apply` does not start a new session, and cancel kills only the shell,
  so `bash -c`'s children survive.
- The CLI has no signal handling; SIGINT kills it, and nothing cancels.
- Local `files()` sets `Files.Tty` to the operator's terminal (the `EPERM` and
  trust problems above).

---

## Shipped on tty-terminal

**Step 1 — script out of the operator's session.**

| Change | Effect |
|--------|--------|
| `Setsid` always (`command.go` `Process`) | Script has its own session and process group; terminal Ctrl-C no longer reaches it. |
| Cancel kills the process group (`kill(-pid, SIGKILL)`, `ESRCH` → done) | Children die with the script. No `WaitDelay`: its timer also fires after a successful exit. |
| `interruptContext` on CLI `Run` (SIGINT, SIGTERM, SIGHUP, SIGQUIT) | First signal cancels the operation. A second restores the terminal, then uses the default action, so a stuck cancel cannot trap the operator. `serve` restores default handling first, or `systemctl stop` would hang. |
| `Run` returns its error; `main` exits | Deferred restores run. Kong's `FatalIfErrorf` calls `os.Exit` and would leave the terminal raw. |

The platform hook `CommandOptions.Apply` is gone: `Setsid`, the group kill,
and `Credential` are set directly in `Process`. Only Linux is supported, and
other platforms fail to build.

**Step 2 — shared helpers.** `creack/pty` and `x/term` are added. `OpenPty`
wraps `pty.Open` and sets close-on-exec on both ends. It replaces the server's
opener and the test helpers. Grouping by open file (`groupByOpenFile`, using
kcmp) and `FileGroups` live in `command`, shared by the CLI, the HTTP
client, and the server. `setRaw` is `term.MakeRaw` with `ISIG` turned back
on. At exec, `ownTerminals` chowns each terminal the script receives to
`Credential`'s uid.

**Step 3 — CLI broker, forwarding only.** This shipped as `OpenBroker`: the
CLI swapped its terminals for a PTY slave and pipes before any backend.
[plan-process-pty.md](plan-process-pty.md) replaced that with `OpenTerminals`.
`operate` still closes the terminals before writing the JSON result, in a
defer, and on the second signal.

Tests: new session; group kill on cancel; Ctrl-C on a PTY cancels and reaps
children; the script gets a ctty locally and over HTTP; `read` under
`stty -echo` on `/dev/tty` hides input and still receives it; an
`ssh-keygen`-style prompt on `/dev/tty` works with stdout redirected; a
leftover background writer is hung up at exit; another terminal on stdout is
a terminal of its own and its settings are unchanged after `stty -echo` in the
script; a read-write file such as `/dev/null` passes through unchanged;
`setRaw` keeps `ISIG`; `serve` dies on SIGTERM; a second signal kills a stuck
CLI.

Still open after the relay moved:

- Nothing calls `Propose`, so there is no gate hold or prompt yet (step 5).
- `tty` on stdin may become `/dev/tty` for bash when no group is `ctty`. Accepted (§ Open questions 1).

---

## Implementation choice

Use [`github.com/creack/pty`](https://github.com/creack/pty) for PTY
allocation and window-size operations. Use `pty.Open`, not `pty.Start`: the
operation executor starts the process later and needs the slave in
`command.Files`. Replace the three hand-written PTY openers (server and tests)
with one wrapper around it.

Use `golang.org/x/term` where its API matches (terminal checks, size, saved
state / restore). `term.MakeRaw` disables `ISIG`, but Ctrl-C must continue to
signal and cancel the CLI, so `setRaw` turns `ISIG` back on with a small
`x/sys/unix` termios call. The CLI puts every terminal the script reads into
raw mode, and leaves a write-only terminal alone.

`creack/pty` deliberately does not provide the higher-level broker. We still
own fd grouping, copy lifetime, prompt gating, signal policy, restore on exit,
and HTTP attach integration. It does remove `/dev/ptmx`, unlock, slave-name,
and window-size ioctl code from this repository.

No library replaces the copy loop. Go's `SetReadDeadline` does not work on a
PTY master (a probe hung), so each copy polls its source with a 100 ms
timeout and checks a stop channel. `containerd/console` and `moby/term` add
nothing over `creack/pty` plus `x/term`.

SSH was considered as a subprotocol for each `tty`/`ctty` attach while
retaining ordinary `r`/`w` attaches. It would provide terminal-mode and resize
messages, but still needs an operation-specific SSH server which allocates a
PTY and hands its slave to a process started later; outer-auth-to-SSH binding
and host-key setup; and the same CLI terminal streams for the trusted prompt. Standard
SSH session semantics launch and own the command rather than supplying one
file group to our operation. Do not add SSH here. Keep its raw/restore,
resize, suspend/resume, and unfiltered-output behaviour as precedent.

---

## Where the PTY sits

The broker described by the first draft of this plan is gone. One rule still
holds: a script never receives a terminal device someone is using. The PTY is
opened by `command.Process` on the host that runs the script, one per terminal
group, and the CLI forwards the operator's own terminals as byte streams.
[plan-process-pty.md](plan-process-pty.md) is that design. The prompt below
does not depend on which backend runs the script. The HTTP client stays free
of prompt logic, and a server is trusted with the keys typed for the script,
never with the operator's device or the operator's approval answer.

### The gate

On the controlling terminal's byte stream, between the operator and the
script's PTY. Other terminals are only copied. Forwarding and exit are in
place; hold and pause come with the prompt (step 5).

- **Forwarding** (normal): operator terminal in raw mode except `ISIG`, so
  Ctrl-C still signals the CLI and cancels the operation. Keys → master;
  master → screen. The script's PTY does its own echo.
- **Hold** while a prompt is showing: stop reading the master. The kernel
  buffer fills and the script blocks on write. No unbounded buffering in the
  CLI, and over HTTP the backpressure reaches the server.
- **Pause input** while a prompt is showing: stop writing keys to the master.
  Keys already forwarded stay in the script's line buffer, so a half-typed
  line resumes after the prompt.
- **Exit**: after the operation, stop the copies and restore the operator's
  terminal. Close the CLI's slave, read the master until `EIO` (all slaves
  closed) or 250 ms (a leftover still holds it), then close the master. Close
  both ends of each pipe.

This is simpler than the console on the old branch: no `io.Pipe` routing of
stdin and no in-memory output buffer. One goroutine still owns all reads of
the operator's terminal so that flushes and reads are ordered.

### The prompt (once something calls `Propose`)

The byte stream from the script is hostile: escape sequences can move the
cursor, erase lines, change modes, write the clipboard (OSC 52), or provoke
replies that arrive as "typed" input (`\x1b[6n`). We do not parse or filter
it; a terminal emulator in the agent would lose. Instead the prompt is safe
because the script is not connected while it is up:

1. Hold output and pause input (the gate).
2. Restore the operator's normal terminal mode for the prompt.
3. Write a reset first (`\x1b[!p\x1b(B\x0f\x1b[0m\r\n`: soft reset, ASCII
   charset, plain text) so earlier output cannot hide the prompt.
4. Discard input for 150 ms after the prompt, then flush the input queue
   (`TCIFLUSH`). Catches reflex typing and query replies.
5. Read one line from the operator's **controlling** terminal only
   (`/dev/tty` in the CLI), never stdin, never some other tty fd. Accept
   only `yes`.
6. Back to forwarding; release the hold.

If the CLI has no controlling terminal, `Propose` returns declined
(auto-no). Do not hang, do not read stdin, do not prompt on a non-ctty
tty (that may be another pane). A distinct "could not ask" error can wait
until remembered approvals exist.

Accepted leftovers: the script can print convincing text *above* the prompt
(the operator must read the `Proposal:` line); between prompts the screen can
be trashed exactly as `ssh host cmd` can trash it.

Federation's start-by-reference *could* approve from another terminal (the
wire is a token plus `POST /start`). Today the token only reaches John's CLI
through `Propose`, and no command exists to approve from elsewhere. Until
that exists, the in-band prompt is the only operator path.

---

## Remaining steps

Each is its own change, in this order. Steps 1–3 are above.

**4. Superseded.** Raw mode is set by the CLI on the operator's terminal, in
[plan-process-pty.md](plan-process-pty.md) step 2. Window size is that plan's
step 3, also done.

**5. Prompt.** Replace `noopProposer` with the gate + prompt above once
federation has a caller. Tests inject the terminal opener so they never block
on a developer's real terminal.

**6. Nix check.** Real VT or `script -qc` in a VM: hidden passphrase, clean
redirected stdout, no `/dev/tty` under `systemd-run`.

---

## Consequences to design for

- **Ctrl-C means cancel**, not "SIGINT to the script" as under `ssh`. An
  interactive tool inside a script cannot be interrupted on its own. Deliberate:
  the operator must always be able to stop the operation.
- **Restore the terminal on every exit.** The CLI closes its terminal streams
  before the result is written, in a defer, and on the second signal
  (SIGINT, SIGTERM, SIGHUP, SIGQUIT) before the default action. Errors return
  from `Run` instead of `os.Exit`, so the defers run.
- **Ctrl-Z.** Forwarded as a byte, the script's PTY would stop the script
  and nothing would resume it. So `ISIG` stays on and Ctrl-Z stops the CLI:
  the CLI restores the terminals it put in raw mode, stops itself, and
  re-enters raw mode on resume (what `vim` and `less` do). The script keeps
  running and blocks when its output buffer fills.
- **Eager key forwarding.** Keys typed while the script is not reading sit in
  its PTY and are dropped at exit, as with `ssh`. Accept.
- **Another terminal given as stdin** (`< /dev/pts/5`) is put in raw mode
  while the operation runs, and restored after. The script receives a PTY,
  not that device. Ctrl-C on the operator's controlling terminal cancels;
  Ctrl-C on the other pane is that pane's own signal and does not reach the
  CLI. The operator chose to give that terminal.
- **Another terminal given as output** (`> /dev/pts/5`) is left as it is.
  The script sees a terminal (`test -t` is true) on a PTY of its own, opened
  at that terminal's size. It keeps that size: no `SIGWINCH` reaches the CLI
  for another session's terminal.
- **A CLI killed with SIGKILL** leaves every terminal it put in raw mode raw.
  `reset` fixes each.
- **An existing `gpg-agent`** shows pinentry on whatever terminal it was
  started with, not the script's PTY. Out of scope.
- **Defence in depth on NixOS:** `dev.tty.legacy_tiocsti = 0` blocks
  injection by unprivileged processes even on their own terminal.

---

## Decisions

| Question | Decision |
|----------|----------|
| PTY implementation | `github.com/creack/pty` (`pty.Open` plus size helpers); one repository wrapper. |
| Terminal state | `golang.org/x/term` for save/restore; `setRaw` is `MakeRaw` then `ISIG` back on via `x/sys/unix`. |
| SSH per terminal attach | No. It does not remove the relay and needs custom operation-bound SSH server semantics, auth/host-key setup, and process handoff. |
| Give the script the operator's terminal as ctty | Never. |
| Give a script a terminal device it did not get from `Process` | Never. `Process` refuses a terminal `*os.File`. |
| Where PTYs are opened | In `command.Process`, on the host that runs the script. See [plan-process-pty.md](plan-process-pty.md). |
| Other terminals on stdio | A PTY of their own, mode `tty`. The script sees `test -t` true. |
| Which source terminals the CLI reconfigures | Any terminal group the script reads: raw with `ISIG`. Write-only terminals are untouched. |
| Ctrl-C | On the operator's controlling terminal: cancels the operation (`ISIG` on). On another terminal: that terminal's own session; neither cancel nor the script. |
| Read-write non-terminal (`/dev/null`) | Passed through unchanged with no attach mode; the HTTP client skips it. |
| Who sets a terminal raw | The CLI, on a terminal the script reads. The HTTP client sets nothing. |
| Filter or prefix script output | No. Hold during prompts; otherwise unfiltered, like `ssh`. |
| Alternate screen for the prompt | No. One alternate buffer; a script already on it is wrecked. |
| How many PTYs | One per terminal group, next to the script. Descriptors on one open file share it. |
| Answer token | `yes` (trimmed, case-insensitive). |
| Answers from stdin | Never. `yes \| secret-agent create` cannot approve. |
| When to prompt | Only if the CLI has a **controlling** terminal (`/dev/tty` opens). Any other tty fd is not enough. Otherwise auto-no (decline), do not hang. |
| Extra fds (ctty not on 0/1/2, or other fds) | Pinned. See § Open questions. Do not inherit all fds. |
| Window size | Each terminal's PTY opens at its size; the controlling terminal's follows `SIGWINCH`. Over HTTP: `window` on the attach, then `POST /operations/{operationId}/window`. [plan-process-pty.md](plan-process-pty.md) § Window size. |

---

## Precedents

- `sudo` with `use_pty`: runs the command on a new PTY specifically so it
  cannot inject into the user's terminal. Closest match to local mode.
- `ssh`: new PTY on the far side, local terminal raw, output unfiltered,
  resize as a control message, restore before suspend and on exit. Behaviour
  to copy, not a transport dependency.
- `tmux` + `ssh`: two PTYs in a row. The shape this plan left behind.
- `script(1)`, `systemd-run --pty`: a PTY forwarder in front of a child.

---

## Open questions

**1. `tty` on stdin may become `/dev/tty`. Decided: live with it.**

`ctty` is installed as the process's controlling terminal. `tty` is not.
Bash, started as a session leader with an unowned terminal on stdin, makes
that terminal its controlling terminal anyway. `cat` does not. This cannot
happen to the operator's terminal. It can happen to a PTY `Process` created,
and only when no group is `ctty`. [http-api.md](http-api.md) says so. The CLI
sends `tty` for every terminal that is not the operator's controlling terminal.

**2. Extra fds — pinned.**

The CLI currently passes only 0, 1 and 2. A controlling terminal that is
not on those (`<in >out 2>err` from a real keyboard) is one case of a
broader need: pass extra descriptors into the script.

Do **not** inherit every fd the CLI has open. Children would see the
agent's database, Unix sockets, lock files, and whatever else. Go already
does not inherit extra fds (`O_CLOEXEC`). Extra fds, when we add them,
should be an explicit list. Until then, redirected stdio means the script
has no `/dev/tty` even if the operator has a keyboard.

**3. Window resize. Decided in [plan-process-pty.md](plan-process-pty.md) § Window size.**

The size is an ioctl, not a signal payload, and it is not in-band on the
attach. Over HTTP it is the attach's `window` and the window endpoint.

**4. When to prompt — decided.**

Prompt only if the CLI has a **controlling** terminal (`/dev/tty` opens).
A tty on some other fd is not "the operator is at this keyboard"; it may
be another pane. No ctty → `Propose` returns declined (auto-no): do not
hang, do not read stdin. `--no-prompt` for an unattended run that *has* a
ctty, and a distinct "could not ask" error for remembered approvals, are
later.

**5. Approve from another window.** Not now.

**6. Debug logs during a prompt.** Later.

Out of scope: Darwin. Delivering the approval across hosts:
[plan-federation.md](plan-federation.md).

---

## References

- `internal/command/command.go`, `relay_linux.go`: `Process`, the relay
- `internal/command/terminals_linux.go`: CLI terminal streams
- `internal/command/files.go`, `group.go`: `FileMode`, `LocalMode`,
  `FileGroups`, grouping by open file
- `internal/command/pty.go`, `termios_linux.go`: `OpenPty`, `setRaw`
- `internal/cli/cli.go`: `interruptContext`, `operate`
- `internal/cli/e2e_linux_test.go`, `interrupt_test.go`,
  `internal/command/terminals_linux_test.go`: terminal tests
- `internal/server/controller.go`, `operation_entry.go`: attach
- `internal/client/attach.go`, `runner.go`: copying attaches
- [http-api.md](http-api.md): attach modes
- [plan-process-pty.md](plan-process-pty.md): the relay and window size
