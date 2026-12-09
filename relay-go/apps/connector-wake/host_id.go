package main

// Port of cloud/apps/connector-wake/src/host-id.ts.

import "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"

// IsHostID reports whether value is a connector host id.
func IsHostID(value string) bool {
	return connectorcontract.IsHostID(value)
}

// HostObjectName returns the one object per host. The canary uses the same
// prefix but can never pass the host id schema.
func HostObjectName(hostID string) string {
	return "host:" + hostID
}
