// Logging helpers shared by the edge port. The TypeScript emits JSON objects
// on the console; the Go equivalents keep the same event payloads.

package edge

import (
	"encoding/json"
	"fmt"
	"os"
)

func warnJSON(fields map[string]any) {
	logJSON(fields, os.Stderr)
}

func errorJSON(fields map[string]any) {
	logJSON(fields, os.Stderr)
}

func logJSON(fields map[string]any, target *os.File) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	fmt.Fprintln(target, string(encoded))
}

func errorMessage(err error) string {
	if err == nil {
		return "unknown"
	}
	return err.Error()
}
