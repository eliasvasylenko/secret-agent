//go:build linux

package command

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pipeStream is a stream for Process. output closes the stream and
// returns everything Process wrote to it.
func pipeStream(t *testing.T) (stream, peer net.Conn, output func() string) {
	t.Helper()
	stream, peer = net.Pipe()
	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(peer)
		got <- b
	}()
	t.Cleanup(func() {
		_ = stream.Close()
		_ = peer.Close()
	})
	return stream, peer, func() string {
		_ = stream.Close()
		return string(<-got)
	}
}

func TestProcess_cttyStreamIsTheControllingTerminal(t *testing.T) {
	stream, _, output := pipeStream(t)
	cmd := New(`test -t 0 && test -t 1 && (exec 3</dev/tty) && echo tty-opened`, nil, "")
	groups := FileGroups{{Fds: []int{0, 1, 2}, Mode: Ctty, File: stream}}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
	if out := output(); !strings.Contains(out, "tty-opened") {
		t.Fatalf("output = %q", out)
	}
}

func TestProcess_ttyStreamIsATerminal(t *testing.T) {
	stream, _, output := pipeStream(t)
	cmd := New(`test -t 0 && test -t 1 && test -t 2 && echo is-tty`, nil, "")
	groups := FileGroups{{Fds: []int{0, 1, 2}, Mode: Tty, File: stream}}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
	if out := output(); !strings.Contains(out, "is-tty") {
		t.Fatalf("output = %q", out)
	}
}

func TestProcess_cttyOnAnotherDescriptor(t *testing.T) {
	stream, _, _ := pipeStream(t)
	// No stdio descriptor is a terminal, but the script still has a
	// controlling one.
	cmd := New(`! test -t 0 && ! test -t 1 && ! test -t 2 && (exec 4<>/dev/tty)`, nil, "")
	groups := fileGroups(t, Files{Fds: []*os.File{devNull(t), devNull(t), devNull(t)}, Tty: NoTty})
	groups = append(groups, FileGroup{Fds: []int{3}, Mode: Ctty, File: stream})
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
}

func TestProcess_terminalOpensAtWindow(t *testing.T) {
	stream, _, output := pipeStream(t)
	cmd := New(`stty size`, nil, "")
	groups := FileGroups{{Fds: []int{0, 1, 2}, Mode: Tty, File: stream, Window: NewWindow(Size{Rows: 24, Cols: 80})}}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
	if out := output(); !strings.Contains(out, "24 80") {
		t.Fatalf("output = %q, want 24 80", out)
	}
}

// Setting the size on the master is what signals the script: Process
// never sends SIGWINCH itself.
func TestProcess_resizeSignalsTheScript(t *testing.T) {
	stream, peer := net.Pipe()
	t.Cleanup(func() {
		_ = stream.Close()
		_ = peer.Close()
	})
	lines := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(peer)
		for scanner.Scan() {
			lines <- strings.TrimSuffix(scanner.Text(), "\r")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	window := NewWindow(Size{Rows: 24, Cols: 80})
	cmd := New(`trap 'stty size; exit' WINCH; echo ready; while :; do sleep 0.05; done`, nil, "")
	groups := FileGroups{{Fds: []int{0, 1, 2}, Mode: Ctty, File: stream, Window: window}}
	done := make(chan error, 1)
	go func() { done <- cmd.Process(ctx, groups, nil) }()

	waitLine(t, lines, "ready")
	window.Set(Size{Rows: 30, Cols: 100})
	waitLine(t, lines, "30 100")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func waitLine(t *testing.T, lines <-chan string, want string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case line := <-lines:
			if line == want {
				return
			}
		case <-timeout:
			t.Fatalf("no line %q", want)
		}
	}
}

func TestProcess_refusesATerminalFile(t *testing.T) {
	slave, master, err := OpenPty()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = master.Close()
		_ = slave.Close()
	})
	cmd := New(`true`, nil, "")
	groups := FileGroups{{Fds: []int{0}, Mode: Tty, File: slave}}
	if err := cmd.Process(context.Background(), groups, nil); err == nil {
		t.Fatal("Process gave the script a terminal it did not open")
	}
}

func TestOwnTerminals_chownsToCredential(t *testing.T) {
	slave, master, err := OpenPty()
	if err != nil {
		t.Skipf("no pseudo terminals: %v", err)
	}
	defer master.Close()
	defer slave.Close()

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	ownTerminals(CommandOptions{Credential: &syscall.Credential{Uid: uid, Gid: gid}}, Files{Fds: []*os.File{slave}})

	var stat unix.Stat_t
	if err := unix.Fstat(int(slave.Fd()), &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Uid != uid || stat.Gid != gid {
		t.Fatalf("slave owner = %d:%d, want %d:%d", stat.Uid, stat.Gid, uid, gid)
	}
}

func TestProcess_readAndWriteStreams(t *testing.T) {
	in, inPeer, _ := pipeStream(t)
	out, _, output := pipeStream(t)
	go func() {
		_, _ = inPeer.Write([]byte("payload\n"))
		_ = inPeer.Close()
	}()
	cmd := New(`! test -t 0 && ! test -t 1 && read -r line && echo "got:$line" && ! read -r more`, nil, "")
	groups := FileGroups{
		{Fds: []int{0}, Mode: Read, File: in},
		{Fds: []int{1, 2}, Mode: Write, File: out},
	}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
	if got := output(); got != "got:payload\n" {
		t.Fatalf("output = %q", got)
	}
}

func TestProcess_keepsOutputWrittenBeforeExit(t *testing.T) {
	const size = 200000
	out, _, output := pipeStream(t)
	cmd := New(`head -c 200000 /dev/zero`, nil, "")
	groups := FileGroups{{Fds: []int{1}, Mode: Write, File: out}}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
	if got := len(output()); got != size {
		t.Fatalf("output = %d bytes, want %d", got, size)
	}
}

func TestProcess_hangsUpLeftover(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	stream, _, _ := pipeStream(t)
	// The leftover ignores the SIGHUP the session leader's exit sends, and
	// writes to the slave it inherited, so only closing the master stops it.
	cmd := New(`trap '' HUP; (while true; do echo leftover || exit; sleep 0.1; done) & echo $! > `+pidFile, nil, "")
	groups := FileGroups{{Fds: []int{0, 1, 2}, Mode: Ctty, File: stream}}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
	pid := waitForPID(t, pidFile)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	deadline := time.Now().Add(3 * time.Second)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("leftover %d still running after hangup", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type brokenStream struct{}

func (brokenStream) Read([]byte) (int, error)  { return 0, io.EOF }
func (brokenStream) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestProcess_brokenOutputLetsTheScriptExit(t *testing.T) {
	cmd := New(`echo x`, nil, "")
	groups := FileGroups{{Fds: []int{1}, Mode: Write, File: brokenStream{}}}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
}

func TestProcess_inputEOFDoesNotCancel(t *testing.T) {
	cmd := New(`cat; sleep 0.1; echo done`, nil, "")
	out, _, output := pipeStream(t)
	groups := FileGroups{
		{Fds: []int{0}, Mode: Read, File: brokenStream{}},
		{Fds: []int{1}, Mode: Write, File: out},
	}
	if err := cmd.Process(context.Background(), groups, nil); err != nil {
		t.Fatal(err)
	}
	if got := output(); got != "done\n" {
		t.Fatalf("output = %q", got)
	}
}

func TestProcess_unknownStreamModeIsRefused(t *testing.T) {
	stream, _, _ := pipeStream(t)
	cmd := New(`true`, nil, "")
	groups := FileGroups{{Fds: []int{0}, File: stream}}
	if err := cmd.Process(context.Background(), groups, nil); err == nil {
		t.Fatal("a stream with no mode was accepted")
	}
}
