//go:build linux

package command

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// OpenPty returns a new pseudo terminal. slave is the terminal the process
// sees; master is the other end. Both are close-on-exec. The master is
// non-blocking, so closing it wakes a blocked read. The slave is blocking,
// as the script expects of its terminal.
func OpenPty() (slave, master *os.File, err error) {
	m, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	n, s, err := openSlave(m)
	if err != nil {
		_ = unix.Close(m)
		return nil, nil, err
	}
	return os.NewFile(uintptr(s), fmt.Sprintf("/dev/pts/%d", n)), os.NewFile(uintptr(m), "/dev/ptmx"), nil
}

// openSlave unlocks the slave and opens it through the master
// (TIOCGPTPEER), not by path. n is its number under /dev/pts.
func openSlave(master int) (n, slave int, err error) {
	if n, err = unix.IoctlGetInt(master, unix.TIOCGPTN); err != nil {
		return 0, 0, err
	}
	if err = unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		return 0, 0, err
	}
	fd, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
	if errno != 0 {
		return 0, 0, errno
	}
	return n, int(fd), nil
}
