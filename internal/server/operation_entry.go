package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/eliasvasylenko/secret-agent/internal/command"
	"github.com/eliasvasylenko/secret-agent/internal/executor"
	"github.com/eliasvasylenko/secret-agent/internal/secrets"
	"github.com/google/uuid"
)

var errNoOperation = NewErrorResponse(http.StatusNotFound, fmt.Errorf("no such operation"))

type operationState string

const (
	operationPending   operationState = "pending"
	operationStarted   operationState = "started"
	operationCompleted operationState = "completed"
	operationFailed    operationState = "failed"
	// closed is not a client state. The map drops the entry, and a stale
	// pointer cannot transition it again.
	operationClosed operationState = "closed"
)

// operationEntry is one operation this process is running: the operation
// record, the attaches, and the run.
//
// It stays pending until start, then started until it finishes completed or
// failed. Cancel or closeIf closes it.
//
// It is not safe for concurrent use; its registration serializes access.
// The identity fields, params, ctx, and done may be read without it.
type operationEntry struct {
	params    executor.OperationParameters
	ctx       context.Context
	cancelRun context.CancelFunc
	done      chan struct{}

	// byFd maps each descriptor to its attachment. ctty is the controlling
	// terminal descriptor, or command.NoTty.
	byFd map[int]*attachment
	ctty int

	// op's identity fields are immutable; its lifecycle fields (StartedBy,
	// StartedAt, CompletedAt, FailedAt, and InstanceId for create) advance
	// as the instance reports them.
	op       secrets.Operation
	state    operationState
	instance *secrets.Instance
}

// newOperationEntry creates a pending operation.
func newOperationEntry(creator, secretId, instanceId string, name secrets.OperationName, params executor.OperationParameters) *operationEntry {
	ctx, cancel := context.WithCancel(context.Background())
	return &operationEntry{
		params:    params,
		ctx:       ctx,
		cancelRun: cancel,
		done:      make(chan struct{}),
		ctty:      command.NoTty,
		op: secrets.Operation{
			Id:         uuid.NewString(),
			SecretId:   secretId,
			InstanceId: instanceId,
			Name:       name,
			Forced:     params.Forced,
			Reason:     params.Reason,
			CreatedBy:  creator,
			CreatedAt:  time.Now(),
		},
		state: operationPending,
	}
}

func (e *operationEntry) id() string        { return e.op.Id }
func (e *operationEntry) createdBy() string { return e.op.CreatedBy }
func (e *operationEntry) secretId() string  { return e.op.SecretId }

func (e *operationEntry) fileGroups() command.FileGroups {
	seen := make(map[*attachment]struct{})
	var groups command.FileGroups
	for _, att := range e.byFd {
		if _, ok := seen[att]; ok {
			continue
		}
		seen[att] = struct{}{}
		groups = append(groups, command.FileGroup{
			Fds:    att.fds,
			Mode:   att.mode,
			File:   att.conn,
			Window: att.window,
		})
	}
	return groups
}

// close stops the run and closes attaches.
func (e *operationEntry) close() {
	e.state = operationClosed
	e.cancelRun()
	e.closeAttachments()
	e.signalDone()
}

// signalDone wakes waiters. Safe to call twice.
func (e *operationEntry) signalDone() {
	select {
	case <-e.done:
	default:
		close(e.done)
	}
}

// wait blocks until the operation finishes, ctx is done, or d elapses.
func (e *operationEntry) wait(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-e.done:
	case <-ctx.Done():
	case <-timer.C:
	}
}

// attachment is one open file for one or more descriptors: the connection
// that carries it, and what the process does with it. Process gives the
// script a pipe or terminal for the connection. window is a terminal's
// size, and nil for a pipe.
type attachment struct {
	fds    []int
	mode   command.FileMode
	conn   net.Conn
	window *command.Window
}

func (e *operationEntry) closeAttachments() {
	seen := map[*attachment]struct{}{}
	for _, att := range e.byFd {
		if _, ok := seen[att]; !ok {
			seen[att] = struct{}{}
			_ = att.conn.Close()
		}
	}
}

func (e *operationEntry) conflict() error {
	return NewErrorResponse(http.StatusConflict, fmt.Errorf("operation already %s", e.state))
}

// attach checks the claim, then takes a connection as the file for these
// descriptors. Each descriptor once, and only one ctty. Pending only.
func (e *operationEntry) attach(principal string, request AttachRequest, take func() (upgrade, error)) (upgrade, error) {
	fds, mode := request.Fds, request.Mode
	if e.createdBy() != principal {
		return upgrade{}, NewErrorResponse(http.StatusForbidden, fmt.Errorf("operation not created by this principal"))
	}
	switch e.state {
	case operationClosed:
		return upgrade{}, errNoOperation
	case operationPending:
	default:
		return upgrade{}, e.conflict()
	}
	for _, fd := range fds {
		if e.byFd[fd] != nil {
			return upgrade{}, NewErrorResponse(http.StatusConflict, fmt.Errorf("fd %d already attached", fd))
		}
	}
	if mode == command.Ctty && e.ctty != command.NoTty {
		return upgrade{}, NewErrorResponse(http.StatusConflict, fmt.Errorf("controlling terminal already attached"))
	}
	u, err := take()
	if err != nil {
		return upgrade{}, err
	}
	att := &attachment{fds: fds, mode: mode, conn: u.Conn}
	if mode.Terminal() {
		att.window = command.NewWindow(request.Window)
	}
	if e.byFd == nil {
		e.byFd = make(map[int]*attachment)
	}
	for _, fd := range fds {
		e.byFd[fd] = att
	}
	if mode == command.Ctty {
		e.ctty = fds[0]
	}
	return u, nil
}

// resize gives the terminal attached at fd a new size, before or after the
// run starts.
func (e *operationEntry) resize(fd int, size command.Size) error {
	switch e.state {
	case operationClosed:
		return errNoOperation
	case operationPending, operationStarted:
	default:
		return e.conflict()
	}
	att := e.byFd[fd]
	if att == nil {
		return NewErrorResponse(http.StatusConflict, fmt.Errorf("fd %d is not attached", fd))
	}
	if !att.mode.Terminal() {
		return NewErrorResponse(http.StatusConflict, fmt.Errorf("fd %d is not a terminal", fd))
	}
	att.window.Set(size)
	return nil
}

// start moves pending to started. Descriptors that were not attached stay
// unattached. The caller runs the operation after this returns.
func (e *operationEntry) start() error {
	switch e.state {
	case operationClosed:
		return errNoOperation
	case operationPending:
	default:
		return e.conflict()
	}
	e.state = operationStarted
	return nil
}

// started records the instance the backend accepted.
func (e *operationEntry) started(instance *secrets.Instance) {
	if instance == nil {
		return
	}
	e.instance = instance
	e.op.StartedBy = instance.Operation.StartedBy
	e.op.StartedAt = instance.Operation.StartedAt
	if e.op.InstanceId == "" {
		e.op.InstanceId = instance.Id
	}
}

// finish moves started to completed or failed, closes the attaches, and
// returns the state it moved to. Anything else is left as it is.
func (e *operationEntry) finish(instance *secrets.Instance, err error) (operationState, bool) {
	if e.state != operationStarted {
		return e.state, false
	}
	if instance != nil {
		e.instance = instance
		e.op.CompletedAt = instance.Operation.CompletedAt
		e.op.FailedAt = instance.Operation.FailedAt
	}
	if err != nil {
		e.state = operationFailed
		if instance == nil {
			log.Printf("operation %s failed without a final instance: %v", e.op.Id, err)
		}
	} else {
		e.state = operationCompleted
	}
	e.cancelRun()
	e.closeAttachments()
	e.signalDone()
	return e.state, true
}

// cancel closes a pending operation immediately. A started one is
// cancelled and stays until watch finishes it. A finished one is left
// alone. closed is true when the map should drop the entry.
func (e *operationEntry) cancel() (err error, closed bool) {
	switch e.state {
	case operationClosed:
		return errNoOperation, false
	case operationStarted:
		e.cancelRun()
		return nil, false
	case operationPending:
		e.close()
		return nil, true
	default:
		return e.conflict(), false
	}
}

// closeIf closes the entry if it is still in state.
func (e *operationEntry) closeIf(state operationState) bool {
	if e.state != state {
		return false
	}
	e.close()
	return true
}

// operationSnapshot is the entry's own state. When the map drops it is not
// part of it.
type operationSnapshot struct {
	operation secrets.Operation
	state     operationState
	instance  *secrets.Instance
}

func (e *operationEntry) snapshot() (operationSnapshot, error) {
	if e.state == operationClosed {
		return operationSnapshot{}, errNoOperation
	}
	return operationSnapshot{operation: e.op, state: e.state, instance: e.instance}, nil
}
