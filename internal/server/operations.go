package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/eliasvasylenko/secret-agent/internal/backend"
	"github.com/eliasvasylenko/secret-agent/internal/command"
	"github.com/eliasvasylenko/secret-agent/internal/secrets"
)

const (
	defaultPendingOperationTTL  = 10 * time.Minute
	defaultFinishedOperationTTL = 2 * time.Minute
)

// operationMap is the operations this process currently holds, by id. An
// operation that is still pending is removed after the pending duration, and
// a finished one after the finished duration. A started operation stays until
// it finishes.
type operationMap struct {
	pending  time.Duration
	finished time.Duration
	m        sync.Map // id -> *registration
}

func newOperationMap(pending, finished time.Duration) operationMap {
	if pending <= 0 {
		pending = defaultPendingOperationTTL
	}
	if finished <= 0 {
		finished = defaultFinishedOperationTTL
	}
	return operationMap{pending: pending, finished: finished}
}

// registration guards one operationEntry. Every use of the entry takes mu.
// expiresAt is when the map removes it; it is zero while the entry is started.
//
// Don't call out while holding mu, except to attach's take.
type registration struct {
	entry *operationEntry

	mu        sync.Mutex
	expiresAt time.Time
	expiry    *time.Timer
}

// add stores e and removes it after the pending duration unless it starts.
func (t *operationMap) add(e *operationEntry) *registration {
	reg := &registration{entry: e}
	t.m.Store(e.id(), reg)
	reg.mu.Lock()
	t.retainLocked(reg, operationPending, t.pending)
	reg.mu.Unlock()
	return reg
}

func (t *operationMap) get(id string) (*registration, error) {
	v, ok := t.m.Load(id)
	if !ok {
		return nil, errNoOperation
	}
	return v.(*registration), nil
}

// retainLocked sets reg's deadline to now plus ttl. When the deadline
// passes, the entry is closed and removed from the map if it is still in
// state. Caller holds reg.mu.
func (t *operationMap) retainLocked(reg *registration, state operationState, ttl time.Duration) {
	reg.stopExpiryLocked()
	reg.expiresAt = time.Now().Add(ttl)
	reg.expiry = time.AfterFunc(ttl, func() {
		reg.mu.Lock()
		defer reg.mu.Unlock()
		// A timer stopped while it fires still gets here.
		if reg.entry.closeIf(state) {
			t.m.Delete(reg.entry.id())
		}
	})
}

// stopExpiryLocked stops the timer and clears the deadline. Caller holds reg.mu.
func (reg *registration) stopExpiryLocked() {
	if reg.expiry != nil {
		reg.expiry.Stop()
		reg.expiry = nil
	}
	reg.expiresAt = time.Time{}
}

// cancel cancels reg. A pending entry is closed and removed. A started entry
// is cancelled and stays until watch records the result.
func (t *operationMap) cancel(reg *registration) error {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	err, closed := reg.entry.cancel()
	if closed {
		reg.stopExpiryLocked()
		t.m.Delete(reg.entry.id())
	}
	return err
}

// finish records how the run ended and removes the entry after the finished duration.
func (t *operationMap) finish(reg *registration, instance *secrets.Instance, err error) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	state, ok := reg.entry.finish(instance, err)
	if ok {
		t.retainLocked(reg, state, t.finished)
	}
}

// watch waits for the run and records how it finished.
func (t *operationMap) watch(reg *registration, handle backend.Handle) {
	go func() {
		ctx := reg.entry.ctx
		final, err := handle.Wait(ctx)
		if ctx.Err() != nil {
			_ = handle.Cancel(context.Background())
			final, err = handle.Wait(context.Background())
		}
		t.finish(reg, final, err)
	}()
}

// errAttachUpgrade means the connection was recorded and the 101 failed.
// The caller cancels the operation.
var errAttachUpgrade = errors.New("attach upgrade failed")

// claimAttach takes a connection as the file for these descriptors, then
// tells the client the upgrade succeeded. take runs under mu after the
// checks, so a start that waits for mu includes the attachment; take must
// not block on the network. accept runs after mu is released. Nothing reads
// the connection before start, so bytes the client sends early reach the
// process.
//
// An error before the connection is taken leaves the response writable.
// errAttachUpgrade means it was recorded and the 101 failed; the caller
// cancels the operation.
func (reg *registration) claimAttach(principal string, request AttachRequest, take func() (upgrade, error)) error {
	reg.mu.Lock()
	u, err := reg.entry.attach(principal, request, take)
	reg.mu.Unlock()
	if err != nil {
		return err
	}
	if err := u.accept(); err != nil {
		return fmt.Errorf("%w: %w", errAttachUpgrade, err)
	}
	return nil
}

// start moves the entry to started and clears its deadline. It returns the
// operation and the files it was attached with; neither changes after this.
func (reg *registration) start() (secrets.Operation, command.FileGroups, error) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if err := reg.entry.start(); err != nil {
		return secrets.Operation{}, nil, err
	}
	reg.stopExpiryLocked()
	return reg.entry.op, reg.entry.fileGroups(), nil
}

// started records the instance the backend accepted.
func (reg *registration) started(instance *secrets.Instance) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.entry.started(instance)
}

// resize gives the terminal attached at fd a new size.
func (reg *registration) resize(fd int, size command.Size) error {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.entry.resize(fd, size)
}

// status reports the entry and when the map will remove it.
func (reg *registration) status() (OperationStatusResponse, error) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	snap, err := reg.entry.snapshot()
	if err != nil {
		return OperationStatusResponse{}, err
	}
	return OperationStatusResponse{
		Operation: snap.operation,
		State:     string(snap.state),
		ExpiresAt: reg.expiresAt,
		Instance:  snap.instance,
	}, nil
}
