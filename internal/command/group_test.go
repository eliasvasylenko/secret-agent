package command

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWindow_setWakesEveryReaderWithTheNewestSize(t *testing.T) {
	w := NewWindow(Size{Rows: 1, Cols: 1})
	_, first := w.Get()
	_, second := w.Get()
	w.Set(Size{Rows: 2, Cols: 2})
	w.Set(Size{Rows: 3, Cols: 3})
	for _, changed := range []<-chan struct{}{first, second} {
		select {
		case <-changed:
		default:
			t.Fatal("a reader was not woken")
		}
	}
	size, changed := w.Get()
	if size != (Size{Rows: 3, Cols: 3}) {
		t.Fatalf("size = %+v, want the newest", size)
	}
	select {
	case <-changed:
		t.Fatal("the newest size reads as changed")
	default:
	}
}

func TestGroupFiles_sameFileSharesAttach(t *testing.T) {
	read, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = read.Close() })
	dupfd, err := syscall.Dup(int(out.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	same := os.NewFile(uintptr(dupfd), out.Name())
	t.Cleanup(func() { _ = same.Close() })

	groups, err := GroupFiles(Files{Fds: []*os.File{nil, out, same}, Tty: NoTty})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want one shared output and no invented stdin", len(groups))
	}
	shared := groups[0]
	if !hasFds(shared.Fds, 1, 2) {
		t.Fatalf("shared fds = %v", shared.Fds)
	}
	if shared.Mode != Write {
		t.Fatalf("shared mode = %s, want w", shared.Mode)
	}
	if shared.File != out && shared.File != same {
		t.Fatal("shared output is not written once")
	}
}

func TestGroupFiles_dupSeparatedByAnotherFile(t *testing.T) {
	read, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = read.Close() })
	dupfd, err := syscall.Dup(int(out.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	same := os.NewFile(uintptr(dupfd), out.Name())
	t.Cleanup(func() { _ = same.Close() })

	path := filepath.Join(t.TempDir(), "other")
	created, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })

	groups, err := GroupFiles(Files{Fds: []*os.File{out, other, same}, Tty: NoTty})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want the dup together and the other file alone", len(groups))
	}
	var dup, alone *FileGroup
	for i := range groups {
		switch len(groups[i].Fds) {
		case 2:
			dup = &groups[i]
		case 1:
			alone = &groups[i]
		}
	}
	if dup == nil || alone == nil {
		t.Fatalf("groups = %+v", groups)
	}
	if dup.Mode != Write || !hasFds(dup.Fds, 0, 2) {
		t.Fatalf("dup group = %+v, want write fds 0 and 2", dup)
	}
	if alone.Mode != Read || alone.Fds[0] != 1 {
		t.Fatalf("other group = %+v, want read fd 1", alone)
	}
}

func TestGroupFiles_twoOpensAreSeparate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	created, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}
	first, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	second, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })

	groups, err := GroupFiles(Files{Fds: []*os.File{first, second}, Tty: NoTty})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want two opens", len(groups))
	}
}

func TestGroupFiles_readWriteFileHasNoMode(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "rw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	groups, err := GroupFiles(Files{Fds: []*os.File{f}, Tty: NoTty})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].Mode != "" || groups[0].File != f {
		t.Fatalf("groups = %+v, want the file with no mode", groups)
	}
}

func TestGroupFiles_ttyIndexOnFirstDescriptor(t *testing.T) {
	term := testPtySlave(t)
	groups, err := GroupFiles(Files{Fds: []*os.File{term}, Tty: 0})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want one", len(groups))
	}
	if groups[0].Mode != Ctty || len(groups[0].Fds) != 1 || groups[0].Fds[0] != 0 {
		t.Fatalf("group = %+v, want ctty fd 0", groups[0])
	}
}

func TestGroupFiles_ttyIndexPromotesGroup(t *testing.T) {
	term := testPtySlave(t)
	dupfd, err := syscall.Dup(int(term.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	same := os.NewFile(uintptr(dupfd), term.Name())
	t.Cleanup(func() { _ = same.Close() })

	groups, err := GroupFiles(Files{Fds: []*os.File{term, same}, Tty: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want one", len(groups))
	}
	group := groups[0]
	if !hasFds(group.Fds, 0, 1) {
		t.Fatalf("fds = %v, want 0 and 1", group.Fds)
	}
	if group.Mode != Ctty {
		t.Fatalf("mode = %s, want ctty", group.Mode)
	}
}

func hasFds(fds []int, want ...int) bool {
	if len(fds) != len(want) {
		return false
	}
	seen := map[int]bool{}
	for _, fd := range fds {
		seen[fd] = true
	}
	for _, fd := range want {
		if !seen[fd] {
			return false
		}
	}
	return true
}

func testPtySlave(t *testing.T) *os.File {
	t.Helper()
	slave, master, err := OpenPty()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = master.Close()
		_ = slave.Close()
	})
	return slave
}
