package observability

// Port of cloud/apps/relay/src/observability/relay-error-redaction.ts. The
// implementation lives in relayerror so processlifecycle can import it without
// a package cycle; these wrappers keep the observability surface unchanged.

import "github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability/relayerror"

// RelayErrorSlug returns the invariant error message when it is a safe slug.
// The bool is false where the TypeScript returns null.
func RelayErrorSlug(err error) (string, bool) {
	return relayerror.Slug(err)
}

// DescribeRelayFailure renders the redacted error description.
func DescribeRelayFailure(err error) string {
	return relayerror.Describe(err)
}
