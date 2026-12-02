//go:build linux

package command

import (
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// setRaw puts f in raw mode but leaves ISIG on, so Ctrl-C still signals
// this process. Restore the previous state with the returned func.
func setRaw(f *os.File) (func(), error) {
	fd := int(f.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	termios, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		_ = term.Restore(fd, state)
		return nil, err
	}
	termios.Lflag |= unix.ISIG
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, termios); err != nil {
		_ = term.Restore(fd, state)
		return nil, err
	}
	return func() { _ = term.Restore(fd, state) }, nil
}

// window reads f's size.
func window(f *os.File) (Size, error) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return Size{}, err
	}
	return Size{Rows: ws.Row, Cols: ws.Col}, nil
}

// setWindow sets the size of the terminal f is a PTY master for. The
// kernel signals SIGWINCH to the terminal's foreground group if the size
// changed. It goes through SyscallConn, since Fd would make f blocking.
func setWindow(f *os.File, s Size) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	err = conn.Control(func(fd uintptr) {
		ioctlErr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: s.Rows, Col: s.Cols})
	})
	if err != nil {
		return err
	}
	return ioctlErr
}
