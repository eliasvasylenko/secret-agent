//go:build linux

package command

import (
	"io"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testPty(t *testing.T) (slave, master *os.File) {
	t.Helper()
	slave, master, err := OpenPty()
	if err != nil {
		t.Skipf("no pseudo terminals: %v", err)
	}
	t.Cleanup(func() {
		_ = master.Close()
		_ = slave.Close()
	})
	return slave, master
}

func testPipe(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})
	return r, w
}

func lflag(t *testing.T, f *os.File) uint32 {
	t.Helper()
	termios, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return termios.Lflag
}

func groupWith(t *testing.T, groups FileGroups, fd int) FileGroup {
	t.Helper()
	for _, group := range groups {
		if slices.Contains(group.Fds, fd) {
			return group
		}
	}
	t.Fatalf("no group for fd %d in %+v", fd, groups)
	return FileGroup{}
}

func TestOpenTerminals_passesNonTerminalsThrough(t *testing.T) {
	slave, _ := testPty(t)
	inR, _ := testPipe(t)
	rw := devNull(t)

	terminals, err := OpenTerminals([]*os.File{inR, slave, rw})
	if err != nil {
		t.Fatal(err)
	}
	defer terminals.Close()

	if in := groupWith(t, terminals.Groups, 0); in.File != inR || in.Mode != Read {
		t.Fatalf("stdin group = %+v", in)
	}
	if out := groupWith(t, terminals.Groups, 1); out.Mode != Tty {
		t.Fatalf("stdout group = %+v", out)
	} else if _, ok := out.File.(*os.File); ok {
		t.Fatal("the terminal was passed as a file")
	}
	if other := groupWith(t, terminals.Groups, 2); other.File != rw || other.Mode.Valid() {
		t.Fatalf("read-write group = %+v", other)
	}
}

func TestOpenTerminals_terminalCarriesItsSize(t *testing.T) {
	slave, master := testPty(t)
	if err := setWindow(master, Size{Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	terminals, err := OpenTerminals([]*os.File{slave})
	if err != nil {
		t.Fatal(err)
	}
	defer terminals.Close()
	if size, _ := terminals.Groups[0].Window.Get(); size != (Size{Rows: 24, Cols: 80}) {
		t.Fatalf("size = %+v, want 24x80", size)
	}
}

func TestOpenTerminals_readTerminalIsRawUntilClose(t *testing.T) {
	slave, _ := testPty(t)
	before := lflag(t, slave)

	terminals, err := OpenTerminals([]*os.File{slave})
	if err != nil {
		t.Fatal(err)
	}
	raw := lflag(t, slave)
	if raw&(unix.ICANON|unix.ECHO) != 0 || raw&unix.ISIG == 0 {
		t.Fatalf("Lflag = %#x, want ICANON and ECHO off, ISIG on", raw)
	}
	terminals.Close()
	if after := lflag(t, slave); after != before {
		t.Fatalf("Lflag after Close = %#x, want %#x", after, before)
	}
}

func TestOpenTerminals_streamCopiesBothWays(t *testing.T) {
	slave, master := testPty(t)
	terminals, err := OpenTerminals([]*os.File{slave})
	if err != nil {
		t.Fatal(err)
	}
	defer terminals.Close()
	stream := terminals.Groups[0].File

	if _, err := master.Write([]byte("in")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	n, err := stream.Read(buf)
	if err != nil || string(buf[:n]) != "in" {
		t.Fatalf("Read = %q, %v", buf[:n], err)
	}

	if _, err := stream.Write([]byte("out")); err != nil {
		t.Fatal(err)
	}
	_ = master.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = master.Read(buf)
	if err != nil || string(buf[:n]) != "out" {
		t.Fatalf("terminal read %q, %v", buf[:n], err)
	}
}

func TestOpenTerminals_closeEndsRead(t *testing.T) {
	slave, _ := testPty(t)
	terminals, err := OpenTerminals([]*os.File{slave})
	if err != nil {
		t.Fatal(err)
	}
	stream := terminals.Groups[0].File
	done := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 8))
		done <- err
	}()
	terminals.Close()
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("Read after Close = %v, want EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read still blocked after Close")
	}
}

func TestOpenTerminals_outputOnlyLeavesSettings(t *testing.T) {
	slave, _ := testPty(t)
	before := lflag(t, slave)
	inR, _ := testPipe(t)
	out, errOut := writeOnlyTty(t, slave)

	terminals, err := OpenTerminals([]*os.File{inR, out, errOut})
	if err != nil {
		t.Fatal(err)
	}
	defer terminals.Close()

	if after := lflag(t, slave); after != before {
		t.Fatalf("output terminal Lflag changed: %#x, want %#x", after, before)
	}
	group := groupWith(t, terminals.Groups, 1)
	if group.Mode != Tty || !hasFds(group.Fds, 1, 2) {
		t.Fatalf("output group = %+v", group)
	}
	if n, err := group.File.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Fatalf("Read = %d, %v; an output terminal reads as empty", n, err)
	}
}

func TestOpenTerminals_writeOnlyStdinLeavesSettings(t *testing.T) {
	slave, _ := testPty(t)
	before := lflag(t, slave)
	in, _ := writeOnlyTty(t, slave)

	terminals, err := OpenTerminals([]*os.File{in})
	if err != nil {
		t.Fatal(err)
	}
	defer terminals.Close()

	if after := lflag(t, slave); after != before {
		t.Fatalf("write-only stdin Lflag changed: %#x, want %#x", after, before)
	}
}

func TestOpenTerminals_terminalOnAnotherDescriptor(t *testing.T) {
	slave, master := testPty(t)
	before := lflag(t, slave)
	inR, _ := testPipe(t)
	_, outW := testPipe(t)
	_, errW := testPipe(t)

	terminals, err := OpenTerminals([]*os.File{inR, outW, errW, slave})
	if err != nil {
		t.Fatal(err)
	}
	defer terminals.Close()

	if after := lflag(t, slave); after != before {
		t.Fatalf("terminal on fd 3 Lflag changed: %#x, want %#x", after, before)
	}
	group := groupWith(t, terminals.Groups, 3)
	if group.Mode != Tty {
		t.Fatalf("fd 3 group = %+v", group)
	}
	if _, err := group.File.Write([]byte("xy")); err != nil {
		t.Fatal(err)
	}
	_ = master.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2)
	n, err := master.Read(buf)
	if err != nil || string(buf[:n]) != "xy" {
		t.Fatalf("terminal read %q, %v", buf[:n], err)
	}
}

func writeOnlyTty(t *testing.T, slave *os.File) (out, errOut *os.File) {
	t.Helper()
	out, err := os.OpenFile(slave.Name(), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	fd, err := unix.Dup(int(out.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	errOut = os.NewFile(uintptr(fd), slave.Name())
	t.Cleanup(func() { _ = errOut.Close() })
	return out, errOut
}
