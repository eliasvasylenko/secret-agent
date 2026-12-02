package client

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/eliasvasylenko/secret-agent/internal/command"
	"github.com/eliasvasylenko/secret-agent/internal/server"
)

func copyAttach(dst io.Writer, src io.Reader, conn io.Closer) error {
	defer conn.Close()
	_, err := io.Copy(dst, src)
	if err != nil && isClosedPipe(err) {
		err = nil
	}
	return err
}

func isClosedPipe(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE)
}

// attached is one FileGroup plus the connection for it. windowChanged is
// closed when the terminal's size changes from the one it attached with.
type attached struct {
	command.FileGroup
	conn          io.ReadWriteCloser
	windowChanged <-chan struct{}
}

func (a attached) close() {
	if a.conn != nil {
		_ = a.conn.Close()
	}
}

// openAttach dials one attach. A terminal opens at size. Tests replace it.
var openAttach = func(c *SecretClient, ctx context.Context, operationId string, group command.FileGroup, size command.Size) (io.ReadWriteCloser, error) {
	request := server.AttachRequest{Fds: group.Fds, Mode: group.Mode, Window: size}
	return c.upgrade(ctx, "/operations/"+operationId+"/attach", request)
}
