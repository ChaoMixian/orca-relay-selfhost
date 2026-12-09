package main

// Fence broker process: config from the environment, routes for the mutation
// lease and the deploy-script runners.

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
)

func main() {
	config, err := LoadConfig(os.LookupEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	app := NewApp(config)
	server := &http.Server{
		Addr:    ":" + strconv.Itoa(config.Port),
		Handler: app,
	}
	fmt.Printf("[relay-fence-broker] listening on port %d\n", config.Port)
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
