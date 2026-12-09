package main

// Port of cloud/apps/push/src/index.ts.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	config, err := LoadPushConfigFromProcess()
	if err != nil {
		return err
	}
	ctx := context.Background()
	database, err := OpenPushDatabase(ctx, clouddatabase.OpenCloudDatabaseInput{
		DatabaseURL:     config.DatabaseURL,
		DataDir:         config.DataDir,
		PoolMax:         config.DatabasePoolMax,
		ApplicationName: "orca-push",
		ReadOnly:        config.Mode == "validation",
	})
	if err != nil {
		return err
	}
	server, err := CreatePushServer(config, database, PushServerOptions{})
	if err != nil {
		_ = database.Close()
		return err
	}
	stopBackground := StartPushBackground(config, struct {
		Challenges    *PushHostChallengeStore
		Sessions      *PushHostSessionStore
		DeliveryStore *DurablePushStore
		Worker        *DurablePushWorker
	}{server.Challenges, server.Sessions, server.DeliveryStore, server.Worker})
	server.Observability.Start(60_000)

	httpServer := &http.Server{Addr: fmt.Sprintf(":%d", config.Port), Handler: server.App}
	listenErr := make(chan error, 1)
	go func() {
		fmt.Printf("[orca-push] listening on %s (port %d)\n", config.PublicURL, config.Port)
		listenErr <- httpServer.ListenAndServe()
	}()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err := <-listenErr:
		if !errors.Is(err, http.ErrServerClosed) {
			server.CloseTransports()
			_ = database.Close()
			return err
		}
		return nil
	case <-signals:
	}

	// Cloud Run sends SIGKILL after ten seconds; leave time for explicit
	// cleanup.
	deadline := time.AfterFunc(9*time.Second, func() { os.Exit(1) })
	defer deadline.Stop()
	drained := server.RequestDrain.Begin()
	connections := make(chan error, 1)
	go func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		defer cancel()
		connections <- httpServer.Shutdown(shutdownCtx)
	}()
	select {
	case <-drained:
	case <-time.After(9 * time.Second):
	}
	stopBackground()
	connectionErr := <-connections
	server.CloseTransports()
	databaseErr := database.Close()
	server.Observability.Stop()
	if connectionErr != nil {
		warnEvent(map[string]any{"event": "orca_push_shutdown_failed"})
	}
	if databaseErr != nil {
		warnEvent(map[string]any{"event": "orca_push_shutdown_failed"})
	}
	return nil
}
