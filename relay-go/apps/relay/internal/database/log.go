package database

import (
	"encoding/json"
	"fmt"
	"os"
)

func logJSON(write func(string), value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return
	}
	write(string(encoded))
}

func warnJSON(value any) {
	logJSON(func(line string) { fmt.Fprintln(os.Stderr, line) }, value)
}

func errorJSON(value any) {
	logJSON(func(line string) { fmt.Fprintln(os.Stderr, line) }, value)
}

func infoJSON(value any) {
	logJSON(func(line string) { fmt.Fprintln(os.Stdout, line) }, value)
}

func consoleWarn(message string) {
	fmt.Fprintln(os.Stderr, message)
}

func consoleLog(message string) {
	fmt.Fprintln(os.Stdout, message)
}
