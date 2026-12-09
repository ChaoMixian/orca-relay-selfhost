package assignment

// Port of cloud/apps/relay/src/assignment/assignment-identity-queue.ts.

import (
	"context"
	"sync"
)

// AssignmentIdentityQueue serializes operations per host identity.
type AssignmentIdentityQueue struct {
	mutex sync.Mutex
	tails map[string]chan struct{}
}

// NewAssignmentIdentityQueue constructs a queue.
func NewAssignmentIdentityQueue() *AssignmentIdentityQueue {
	return &AssignmentIdentityQueue{tails: make(map[string]chan struct{})}
}

// Run executes operation after every earlier operation for identity finished.
func (q *AssignmentIdentityQueue) Run(ctx context.Context, identity AssignmentIdentity, operation func() error) error {
	key := assignmentKey(identity.UserID, identity.RelayHostID)
	q.mutex.Lock()
	if q.tails == nil {
		q.tails = make(map[string]chan struct{})
	}
	previous := q.tails[key]
	done := make(chan struct{})
	q.tails[key] = done
	q.mutex.Unlock()

	if previous != nil {
		select {
		case <-previous:
		case <-ctx.Done():
			close(done)
			q.forget(key, done)
			return ctx.Err()
		}
	}
	defer func() {
		close(done)
		q.forget(key, done)
	}()
	return operation()
}

func (q *AssignmentIdentityQueue) forget(key string, done chan struct{}) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	if q.tails[key] == done {
		delete(q.tails, key)
	}
}
