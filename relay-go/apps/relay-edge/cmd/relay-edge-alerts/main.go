package main

// Relay edge alerts cron: the scheduled Worker's replacement. Runs the same
// evaluation every 5 minutes and logs the messages it posts.

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay-edge/internal/edgeapp"
)

func main() {
	env := edgeapp.AlertsEnv{
		AccountID:           os.Getenv("ACCOUNT_ID"),
		Dataset:             os.Getenv("DATASET"),
		Environment:         os.Getenv("ENVIRONMENT"),
		AEReadToken:         os.Getenv("AE_READ_TOKEN"),
		AlertWebhookURL:     os.Getenv("ALERT_WEBHOOK_URL"),
		MinVolume:           os.Getenv("MIN_VOLUME"),
		EdgeProbeURL:        os.Getenv("EDGE_PROBE_URL"),
		ReconnectSurgeMin:   os.Getenv("RECONNECT_SURGE_MIN"),
		CFGraphQLToken:      os.Getenv("CF_GRAPHQL_TOKEN"),
		CFGraphQLUseAEToken: os.Getenv("CF_GRAPHQL_USE_AE_TOKEN"),
		CFScriptName:        os.Getenv("CF_SCRIPT_NAME"),
		CFDONamespaceIDs:    os.Getenv("CF_DO_NAMESPACE_IDS"),
		CFErrorsMin:         os.Getenv("CF_ERRORS_MIN"),
		CFErrorsPct:         os.Getenv("CF_ERRORS_PCT"),
	}
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		for _, message := range edgeapp.EvaluateAlerts(ctx, env, time.Now().UnixMilli()) {
			log.Print(message)
		}
	}
	run()
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	for {
		select {
		case <-ticker.C:
			run()
		case <-signals:
			return
		}
	}
}
