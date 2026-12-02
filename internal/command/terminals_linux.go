//go:build linux

package command

import (
	"io"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Terminals is the caller's descriptors as groups for Process. A terminal
// is never passed on as a device: it becomes a byte stream, and Process
// gives the script a PTY of its own. A terminal the script reads (the
// controlling terminal, or one on stdin) is raw with ISIG on while it is
// open: the far PTY does echo and line editing, and Ctrl-C still signals
// this process. Other terminals and their settings are left alone.
// Close restores them.
//
// Each terminal group's Window is the terminal's size. Only the controlling
// terminal's Window changes after that: this process gets SIGWINCH for
// that terminal only.
type Terminals struct {
	Groups FileGroups

	raw     []*terminal
	ctty    *os.File // the controlling terminal, if a group holds it
	window  *Window  // the controlling terminal's size
	wake    int      // write end of a pipe; closing it ends every blocked Read
	signals chan os.Signal
	done    chan struct{}
	once    sync.Once
}

// OpenTerminals groups fds by open file. Index is the descriptor number;
// nil slots are skipped.
func OpenTerminals(fds []*os.File) (*Terminals, error) {
	files := Files{Fds: fds, Tty: NoTty}
	for fd, f := range fds {
		if f != nil && ControllingTerminal(f) {
			files.Tty = fd
			break
		}
	}
	groups, err := GroupFiles(files)
	if err != nil {
		return nil, err
	}
	var wake [2]int
	if err := unix.Pipe2(wake[:], unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	t := &Terminals{Groups: groups, wake: wake[1]}
	for i, group := range groups {
		if !group.Mode.Terminal() {
			continue
		}
		f := group.File.(*os.File)
		size, err := window(f)
		if err != nil {
			t.Close()
			return nil, err
		}
		t.Groups[i].Window = NewWindow(size)
		if group.Mode == Ctty {
			t.ctty = f
			t.window = t.Groups[i].Window
		}
		term := &terminal{file: f, wake: wake[0]}
		if (group.Mode == Ctty || slices.Contains(group.Fds, 0)) && readable(f) {
			if err := term.makeRaw(); err != nil {
				t.Close()
				return nil, err
			}
			term.read = true
			t.raw = append(t.raw, term)
		}
		t.Groups[i].File = term
	}
	t.watchSignals()
	return t, nil
}

// Close stops the streams and restores the terminals. Safe to call more
// than once and on nil.
func (t *Terminals) Close() {
	if t == nil {
		return
	}
	t.once.Do(func() {
		_ = unix.Close(t.wake)
		if t.signals != nil {
			signal.Stop(t.signals)
			close(t.signals)
			<-t.done
		}
		for _, term := range t.raw {
			term.restore()
		}
	})
}

// watchSignals handles Ctrl-Z while a terminal is raw, and SIGWINCH while
// a group holds the controlling terminal. After either, the controlling
// terminal's size is read again, since it may have changed while stopped.
func (t *Terminals) watchSignals() {
	var watched []os.Signal
	if len(t.raw) > 0 {
		watched = append(watched, syscall.SIGTSTP)
	}
	if t.ctty != nil {
		watched = append(watched, syscall.SIGWINCH)
	}
	if len(watched) == 0 {
		return
	}
	t.signals = make(chan os.Signal, 1)
	t.done = make(chan struct{})
	signal.Notify(t.signals, watched...)
	go func() {
		defer close(t.done)
		for sig := range t.signals {
			if sig == syscall.SIGTSTP {
				t.suspend()
			}
			t.readWindow()
		}
	}()
}

// suspend restores the raw terminals, stops this process, and makes them
// raw again on resume.
func (t *Terminals) suspend() {
	for _, term := range t.raw {
		term.restore()
	}
	_ = unix.Kill(unix.Getpid(), unix.SIGSTOP)
	for _, term := range t.raw {
		_ = term.makeRaw()
	}
}

func (t *Terminals) readWindow() {
	if t.ctty == nil {
		return
	}
	if size, err := window(t.ctty); err == nil {
		t.window.Set(size)
	}
}

func readable(f *os.File) bool {
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	return err == nil && flags&unix.O_ACCMODE != unix.O_WRONLY
}

// terminal is one of the caller's terminals as a stream. A terminal the
// script does not read reads as empty. makeRaw and restore are never
// concurrent: the Ctrl-Z goroutine has exited before Close restores.
type terminal struct {
	file  *os.File
	read  bool
	wake  int // read end; never closed, as an unjoined Read may still poll it
	saved func()
}

func (t *terminal) makeRaw() error {
	restore, err := setRaw(t.file)
	if err != nil {
		return err
	}
	t.saved = restore
	return nil
}

func (t *terminal) restore() {
	if t.saved != nil {
		t.saved()
		t.saved = nil
	}
}

// Read waits until the terminal is readable or Close closes the wake
// pipe. The terminal itself stays open and blocking.
func (t *terminal) Read(p []byte) (int, error) {
	if !t.read {
		return 0, io.EOF
	}
	ready, err := waitRead(int(t.file.Fd()), t.wake)
	if err != nil {
		return 0, err
	}
	if !ready {
		return 0, io.EOF
	}
	return t.file.Read(p)
}

// waitRead waits until fd can be read, or wake's write end is closed.
// ready is false when wake fires.
func waitRead(fd, wake int) (ready bool, err error) {
	fds := []unix.PollFd{
		{Fd: int32(fd), Events: unix.POLLIN},
		{Fd: int32(wake), Events: unix.POLLIN},
	}
	for {
		_, err = unix.Poll(fds, -1)
		if err != unix.EINTR {
			break
		}
	}
	return err == nil && fds[1].Revents == 0, err
}

func (t *terminal) Write(p []byte) (int, error) {
	return t.file.Write(p)
}
