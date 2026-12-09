package processhost

import (
	"errors"
	"sync"
)

// ExitProvenConnection is a connection whose Close reports whether exit was proven.
type ExitProvenConnection interface {
	Close() (bool, error)
}

// CancelProcessAcquisitionInput describes an acquisition that must be cancelled
// with proof that the process exited.
type CancelProcessAcquisitionInput struct {
	Cancel     func()
	Connection func() ExitProvenConnection
	ExitProven func() bool
	Finished   <-chan struct{}
}

// CancelProcessAcquisition cancels, proves exit through either connection, and
// reports whether exit was proven.
func CancelProcessAcquisition(input CancelProcessAcquisitionInput) (bool, error) {
	input.Cancel()
	connectionBeforeFinish := input.Connection()
	if connectionBeforeFinish != nil {
		closed, err := connectionBeforeFinish.Close()
		if err != nil {
			return false, err
		}
		if !closed {
			return false, nil
		}
	}
	if input.Finished != nil {
		<-input.Finished
	}
	if input.ExitProven() {
		return true, nil
	}
	connectionAfterFinish := input.Connection()
	if connectionAfterFinish == nil || connectionAfterFinish == connectionBeforeFinish {
		return true, nil
	}
	closed, err := connectionAfterFinish.Close()
	if err != nil {
		return false, err
	}
	return closed, nil
}

// AggregateError mirrors the JS AggregateError surface used by registry closing.
type AggregateError struct {
	Message string
	Errors  []error
}

func (e *AggregateError) Error() string { return e.Message }

// Unwrap exposes the aggregated errors.
func (e *AggregateError) Unwrap() []error { return e.Errors }

// CloseProcessRegistryInput describes a registry close with retries.
type CloseProcessRegistryInput struct {
	Attempts       int
	HasEntries     func() bool
	EntryIDs       func() []string
	CloseEntry     func(id string) (bool, error)
	FailureMessage string
}

// CloseProcessRegistry retries closing every entry until the registry is empty.
func CloseProcessRegistry(input CloseProcessRegistryInput) error {
	var errs []error
	for attempt := 0; attempt < input.Attempts && input.HasEntries(); attempt++ {
		ids := input.EntryIDs()
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				if _, err := input.CloseEntry(id); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}(id)
		}
		wg.Wait()
	}
	if !input.HasEntries() {
		return nil
	}
	if len(errs) > 0 {
		return &AggregateError{Message: input.FailureMessage, Errors: errs}
	}
	return errors.New(input.FailureMessage)
}
