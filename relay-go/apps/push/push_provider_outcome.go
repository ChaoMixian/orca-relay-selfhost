package main

// Port of cloud/apps/push/src/providers/push-provider-outcome.ts.

// PushProviderOutcome is what a provider send resolved to, before the send
// route maps it onto the contract statuses.
type PushProviderOutcome struct {
	Status       string // sent | dead | error
	Reason       string
	Retryable    bool
	RetryAfterMs *int64
}

func sentOutcome() PushProviderOutcome { return PushProviderOutcome{Status: "sent"} }
func deadOutcome(reason string) PushProviderOutcome {
	return PushProviderOutcome{Status: "dead", Reason: reason}
}
func errorOutcome(reason string) PushProviderOutcome {
	return PushProviderOutcome{Status: "error", Reason: reason}
}
