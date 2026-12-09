// Command relay runs the self-hosted Orca relay: director/cell HTTP routes,
// the websocket upgrade surface, heartbeats and background maintenance.
package main

import (
	"fmt"
	"os"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/relayapp"
)

func main() {
	if err := relayapp.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "[orca-relay] "+err.Error())
		os.Exit(1)
	}
}
