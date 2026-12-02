package command

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// FileGroup is one open file and every descriptor that refers to it.
// File is the caller's end: a non-terminal *os.File the process is given
// as it is, or a stream Process copies through a pipe or terminal of its
// own.
//
// A terminal stream's PTY takes its size from Window, and follows it as it
// changes. Window is nil for a stream that is not a terminal.
type FileGroup struct {
	Fds    []int
	Mode   FileMode
	File   io.ReadWriter
	Window *Window
}

// Size is a terminal's size in character cells.
type Size struct {
	Rows uint16 `json:"rows"`
	Cols uint16 `json:"cols"`
}

// Window is a terminal's size as it changes. It is safe for concurrent use.
type Window struct {
	current atomic.Pointer[windowSize]
}

// windowSize is one size of a Window. changed is closed when the next one
// replaces it.
type windowSize struct {
	size    Size
	changed chan struct{}
}

func NewWindow(s Size) *Window {
	w := &Window{}
	w.current.Store(&windowSize{size: s, changed: make(chan struct{})})
	return w
}

// Get returns the size, and a channel that is closed when it changes.
func (w *Window) Get() (Size, <-chan struct{}) {
	c := w.current.Load()
	return c.size, c.changed
}

// Set changes the size, which wakes everyone waiting on the last one.
func (w *Window) Set(s Size) {
	old := w.current.Swap(&windowSize{size: s, changed: make(chan struct{})})
	close(old.changed)
}

// FileGroups is the attach list: one FileGroup per open file.
type FileGroups []FileGroup

// GroupFiles groups a dup into one FileGroup and leaves a second open as
// its own. Nil slots are skipped. A read-write non-terminal keeps an
// empty Mode. Files.Tty turns a tty group into ctty.
func GroupFiles(files Files) (FileGroups, error) {
	groups, err := groupByOpenFile(files.Fds)
	if err != nil {
		return nil, err
	}
	for i := range groups {
		mode, err := LocalMode(groups[i].File.(*os.File))
		if errors.Is(err, errReadWriteFile) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("fd %d: %w", minFd(groups[i].Fds), err)
		}
		if files.Tty != NoTty && slices.Contains(groups[i].Fds, files.Tty) && mode == Tty {
			mode = Ctty
		}
		groups[i].Mode = mode
	}
	return groups, nil
}

func groupByOpenFile(fds []*os.File) (FileGroups, error) {
	var entries []fdFile
	for fd, file := range fds {
		if file != nil {
			entries = append(entries, fdFile{fd: fd, file: file})
		}
	}
	if err := sortByOpenFile(entries); err != nil {
		return nil, err
	}

	var groups FileGroups
	for i, entry := range entries {
		if i > 0 {
			cmp, err := compareOpenFiles(entries[i-1].file, entry.file)
			if err != nil {
				return nil, fmt.Errorf("fd %d: %w", entry.fd, err)
			}
			if cmp == 0 {
				group := &groups[len(groups)-1]
				group.Fds = append(group.Fds, entry.fd)
				continue
			}
		}
		groups = append(groups, FileGroup{Fds: []int{entry.fd}, File: entry.file})
	}
	return groups, nil
}

func minFd(fds []int) int {
	m := fds[0]
	for _, fd := range fds[1:] {
		if fd < m {
			m = fd
		}
	}
	return m
}

type fdFile struct {
	fd   int
	file *os.File
}

// sortByOpenFile orders entries so a dup sits next to its original.
func sortByOpenFile(entries []fdFile) error {
	var sortErr error
	slices.SortFunc(entries, func(a, b fdFile) int {
		if sortErr != nil {
			return 0
		}
		cmp, err := compareOpenFiles(a.file, b.file)
		if err != nil {
			sortErr = fmt.Errorf("fd %d: %w", b.fd, err)
			return 0
		}
		return cmp
	})
	return sortErr
}

// kcmpFile is KCMP_FILE.
const kcmpFile = 0

// compareOpenFiles orders a and b by open file description.
// -1, 0, or 1, same as cmp.Compare.
func compareOpenFiles(a, b *os.File) (int, error) {
	if a == b {
		return 0, nil
	}
	res, _, errno := unix.Syscall6(unix.SYS_KCMP,
		uintptr(os.Getpid()), uintptr(os.Getpid()),
		kcmpFile, uintptr(a.Fd()), uintptr(b.Fd()), 0)
	if errno != 0 {
		return 0, errno
	}
	switch res {
	case 0:
		return 0, nil
	case 1:
		return -1, nil
	case 2:
		return 1, nil
	default:
		return 0, fmt.Errorf("kcmp returned %d", res)
	}
}
