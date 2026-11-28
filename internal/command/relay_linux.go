//go:build linux

package command

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const drainTimeout = 250 * time.Millisecond

// relay is the script's side of each group. A stream is copied through a
// PTY (tty, ctty) or a pipe (r, w) that the script receives. An *os.File
// that is not a terminal is given to the script as it is.
type relay struct {
	files Files
	// script are the ends the script receives that the relay opened. here
	// are the PTY masters and the other pipe ends.
	script []*os.File
	here   []*os.File
	output sync.WaitGroup
}

func openRelay(groups FileGroups) (*relay, error) {
	h := &relay{files: Files{Tty: NoTty}}
	for _, group := range groups {
		if err := h.open(group); err != nil {
			h.close()
			return nil, err
		}
	}
	return h, nil
}

func (h *relay) open(group FileGroup) error {
	if group.File == nil || len(group.Fds) == 0 {
		return nil
	}
	for _, fd := range group.Fds {
		if fd < 0 || fd > MaxFd {
			return fmt.Errorf("fd %d out of range", fd)
		}
	}
	script, ok := group.File.(*os.File)
	if ok && Terminal(script) {
		return fmt.Errorf("fds %v: a terminal must be passed as a stream", group.Fds)
	}
	if !ok {
		var err error
		if script, err = h.copy(group); err != nil {
			return err
		}
	}
	for _, fd := range group.Fds {
		h.files.place(fd, script)
	}
	if group.Mode == Ctty {
		if fd := minFd(group.Fds); h.files.Tty == NoTty || fd < h.files.Tty {
			h.files.Tty = fd
		}
	}
	return nil
}

// copy opens the script's end for a stream and starts the copies. Input
// copies are not joined: the stream's owner closes it to stop one.
func (h *relay) copy(group FileGroup) (*os.File, error) {
	src := group.File
	switch group.Mode {
	case Tty, Ctty:
		slave, master, err := OpenPty()
		if err != nil {
			return nil, err
		}
		h.keep(slave, master)
		go func() { _, _ = io.Copy(master, src) }()
		h.copyOutput(src, master)
		return slave, nil
	case Read:
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		h.keep(r, w)
		go func() {
			_, _ = io.Copy(w, src)
			_ = w.Close()
		}()
		return r, nil
	case Write:
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		h.keep(w, r)
		h.copyOutput(src, r)
		return w, nil
	default:
		return nil, fmt.Errorf("fds %v: unknown attach mode %q", group.Fds, group.Mode)
	}
}

func (h *relay) keep(script, here *os.File) {
	h.script = append(h.script, script)
	h.here = append(h.here, here)
}

func (h *relay) copyOutput(dst io.Writer, src *os.File) {
	h.output.Add(1)
	go func() {
		defer h.output.Done()
		_, _ = io.Copy(dst, src)
	}()
}

// close reads output until every holder of the script's ends has closed
// them, or drainTimeout passes because a leftover still holds one. Then
// it closes the masters and pipes, which hangs up the leftover and
// unblocks the copy.
func (h *relay) close() {
	// The relay's copies of the script's ends. Output ends once the script
	// and its children have closed theirs too.
	for _, f := range h.script {
		_ = f.Close()
	}
	waitTimeout(&h.output, drainTimeout)
	for _, f := range h.here {
		_ = f.Close()
	}
	h.output.Wait()
}

func waitTimeout(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(d):
	}
}
