package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

const AttachUpgradeProtocol = "secret-agent-process/1"

const switchingProtocols = "HTTP/1.1 101 Switching Protocols\r\n" +
	"Connection: Upgrade\r\n" +
	"Upgrade: " + AttachUpgradeProtocol + "\r\n\r\n"

// upgrade is a connection taken from an HTTP response before the 101.
// Conn is the file. accept tells the client the upgrade succeeded, and
// is bound to this connection.
type upgrade struct {
	net.Conn
	accept func() error
}

// takeUpgrade takes the connection from w without writing to it.
func takeUpgrade(w http.ResponseWriter) (upgrade, error) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return upgrade{}, NewErrorResponse(http.StatusInternalServerError, fmt.Errorf("response writer does not support hijacking"))
	}
	conn, bufrw, err := hijacker.Hijack()
	if err != nil {
		return upgrade{}, NewErrorResponse(http.StatusInternalServerError, err)
	}
	taken := attachConn{Reader: bufrw.Reader, Conn: conn}
	return upgrade{
		Conn: taken,
		accept: func() error {
			_, err := io.WriteString(taken, switchingProtocols)
			return err
		},
	}, nil
}

// attachConn reads through the hijack buffer, so bytes sent ahead of the
// 101 are not dropped.
type attachConn struct {
	io.Reader
	net.Conn
}

func (c attachConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }

func connectionUpgrade(r *http.Request, protocol string) bool {
	if !headerContainsToken(r.Header.Values("Connection"), "upgrade") {
		return false
	}
	return headerContainsToken(r.Header.Values("Upgrade"), protocol)
}

func headerContainsToken(values []string, token string) bool {
	for _, value := range values {
		for _, part := range splitHeaderList(value) {
			if strings.EqualFold(part, token) {
				return true
			}
		}
	}
	return false
}

func splitHeaderList(value string) []string {
	var parts []string
	for _, segment := range strings.Split(value, ",") {
		part := strings.TrimSpace(segment)
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}
