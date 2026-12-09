// Package relaycontract is the Go port of the @orca-cloud/relay-contract
// TypeScript package.
//
// index.ts only re-exports the sibling modules; in Go every module is part of
// this single package, so the barrel file has no code to mirror. The package
// documentation carries the mapping instead:
//
//	admission-budgets.ts        admission_budgets.go
//	assignment-invariants.ts    assignment_invariants.go
//	close-codes.ts              close_codes.go
//	control-continuity.ts       control_continuity.go
//	control-messages.ts         control_messages.go
//	credential-messages.ts      credential_messages.go
//	director-messages.ts        director_messages.go
//	host-close-reason.ts        host_close_reason.go
//	host-proof-transcript.ts    host_proof_transcript.go
//	idle-regional-rehome.ts     idle_regional_rehome.go
//	index.ts                    index.go (this file)
//	ingress-header.ts           ingress_header.go
//	persistence-invariants.ts   persistence_invariants.go
//	protocol-limits.ts          protocol_limits.go
//	region-correction.ts        region_correction.go
//	relay-regions.ts            relay_regions.go
//	resume-confirmation-contract.ts resume_confirmation_contract.go
//	splice-state-machine.ts     splice_state_machine.go
//	wire-scalars.ts             wire_scalars.go
package relaycontract
