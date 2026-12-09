package processhost

import "sync"

// RetryableProcessExitProof shares one in-flight proof attempt and clears it
// when the attempt fails to prove exit, allowing a later retry.
type RetryableProcessExitProof[Result any] struct {
	mu       sync.Mutex
	isProven func(Result) bool
	inFlight *proofAttempt[Result]
}

type proofAttempt[Result any] struct {
	done   chan struct{}
	result Result
	err    error
}

// NewRetryableProcessExitProof builds a proof around isProven.
func NewRetryableProcessExitProof[Result any](isProven func(Result) bool) *RetryableProcessExitProof[Result] {
	return &RetryableProcessExitProof[Result]{isProven: isProven}
}

// Run joins the current attempt or starts proveExit.
func (p *RetryableProcessExitProof[Result]) Run(proveExit func() (Result, error)) (Result, error) {
	p.mu.Lock()
	if p.inFlight != nil {
		attempt := p.inFlight
		p.mu.Unlock()
		<-attempt.done
		return attempt.result, attempt.err
	}
	attempt := &proofAttempt[Result]{done: make(chan struct{})}
	p.inFlight = attempt
	p.mu.Unlock()

	result, err := proveExit()
	attempt.result = result
	attempt.err = err
	close(attempt.done)

	p.mu.Lock()
	if p.inFlight == attempt && (err != nil || !p.isProven(result)) {
		p.inFlight = nil
	}
	p.mu.Unlock()
	return result, err
}
