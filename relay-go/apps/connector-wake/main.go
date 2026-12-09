package main

// Runnable connector-wake process: the wake Worker's HTTP routes plus, with
// -alerts, its alerts cron. See config.go for the environment.
//
//	PORT (8790), HOST (127.0.0.1)
//	WAKE_JWKS_URL / WAKE_JWKS, WAKE_AUTH_ISSUER
//	WAKE_ADMIN_KEY, WAKE_ADMIN_KEY_NEXT, WAKE_ADMIN_ISSUER
//	WAKE_REFUSE_COUNTRIES (CN), SPIKE_DEBUG, EDGE_VERSION
//	-alerts -alerts-interval (5m) -state-file: the alerts Worker's env vars.

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	addr := flag.String("addr", "", "listen address (default HOST:PORT)")
	alerts := flag.Bool("alerts", false, "run one alerts pass and exit")
	alertsInterval := flag.Duration("alerts-interval", 5*time.Minute, "with -alerts, repeat this often (0 runs once)")
	stateFile := flag.String("state-file", os.Getenv("ALERT_STATE_FILE"), "ALERT_STATE JSON file (empty: unbound)")
	flag.Parse()

	logger := log.New(os.Stderr, "", log.LstdFlags)
	if *alerts {
		runAlertsCommand(logger, *stateFile, *alertsInterval)
		return
	}
	env := NewEnvFromOS()
	env.Logger = logger
	if _, err := env.WakeConfigOf(); err != nil {
		logger.Printf("connector-wake: config: %v", err)
		os.Exit(1)
	}
	listen := *addr
	if listen == "" {
		host := os.Getenv("HOST")
		if host == "" {
			host = "127.0.0.1"
		}
		port := os.Getenv("PORT")
		if port == "" {
			port = "8790"
		}
		listen = net.JoinHostPort(host, port)
	}
	server := &http.Server{
		Addr:              listen,
		Handler:           NewWorker(env),
		ReadHeaderTimeout: 10 * time.Second,
	}
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-shutdown
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()
	logger.Printf("connector-wake: listening %s", listen)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Printf("connector-wake: %v", err)
		os.Exit(1)
	}
}

func alertsEnvFromOS(stateFile string) *AlertsEnv {
	env := &AlertsEnv{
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
		CFDoNamespaceIDs:    os.Getenv("CF_DO_NAMESPACE_IDS"),
		CFErrorsMin:         os.Getenv("CF_ERRORS_MIN"),
		CFErrorsPct:         os.Getenv("CF_ERRORS_PCT"),
		NoSocketPct:         os.Getenv("NO_SOCKET_PCT"),
		NoSocketMin:         os.Getenv("NO_SOCKET_MIN"),
		AuthMinUpgrades:     os.Getenv("AUTH_MIN_UPGRADES"),
		AlertsOff:           os.Getenv("ALERTS_OFF"),
	}
	if stateFile != "" {
		env.AlertState = &FileKVStore{Path: stateFile}
	}
	return env
}

func runAlertsCommand(logger *log.Logger, stateFile string, interval time.Duration) {
	env := alertsEnvFromOS(stateFile)
	env.Logger = logger
	ctx := context.Background()
	if interval <= 0 {
		Evaluate(ctx, env, time.Now().UnixMilli(), nil)
		return
	}
	for {
		started := time.Now()
		Evaluate(ctx, env, started.UnixMilli(), nil)
		time.Sleep(interval)
	}
}
