package clouddatabase

// Port of cloud/packages/cloud-database/src/cloud-notifications.ts.

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	listenConnectionTimeoutMs = int64(2_000)
	listenRetryBaseMs         = int64(1_000)
	listenRetryMaxMs          = int64(30_000)
)

// LISTEN takes no bind parameters, so a channel is a plain identifier.
var channelNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ListenHandlers mirrors ListenHandlers.
type ListenHandlers struct {
	OnNotify    func(payload string)
	OnReconnect func()
}

// CloudNotifications mirrors the TS CloudNotifications interface.
type CloudNotifications interface {
	// Notify sends Postgres NOTIFY on the caller's connection, so inside a
	// transaction it is sent at commit. SQLite wakes this process's listeners.
	Notify(ctx context.Context, database CloudDatabase, channel, payload string) error
	// Listen holds one dedicated connection (Postgres) and calls OnReconnect
	// after listening again, because notifications sent while it was down are
	// lost.
	Listen(ctx context.Context, channel string, handlers ListenHandlers) (func() error, error)
}

type localListener struct {
	handlers ListenHandlers
}

type localNotifications struct {
	mu        sync.Mutex
	listeners map[string]map[uint64]localListener
	nextID    uint64
}

// OpenCloudNotifications opens notifications; without a database URL they stay
// in this process.
func OpenCloudNotifications(input struct {
	DatabaseURL     string
	ApplicationName string
}) CloudNotifications {
	local := &localNotifications{listeners: map[string]map[uint64]localListener{}}
	return &cloudNotifications{local: local, input: input}
}

type cloudNotifications struct {
	local *localNotifications
	input struct {
		DatabaseURL     string
		ApplicationName string
	}
}

func requireChannel(channel string) error {
	if !channelNamePattern.MatchString(channel) {
		return errors.New("invalid_listen_channel")
	}
	return nil
}

func (n *cloudNotifications) Notify(
	ctx context.Context,
	database CloudDatabase,
	channel string,
	payload string,
) error {
	if err := requireChannel(channel); err != nil {
		return err
	}
	if database.Dialect() == DialectPostgres {
		_, err := database.Query(ctx, "SELECT pg_notify(?, ?)", channel, payload)
		return err
	}
	n.local.emit(channel, payload)
	return nil
}

func (n *localNotifications) emit(channel, payload string) {
	n.mu.Lock()
	listeners := make([]localListener, 0, len(n.listeners[channel]))
	for _, listener := range n.listeners[channel] {
		listeners = append(listeners, listener)
	}
	n.mu.Unlock()
	for _, listener := range listeners {
		listener.handlers.OnNotify(payload)
	}
}

func (n *cloudNotifications) Listen(
	ctx context.Context,
	channel string,
	handlers ListenHandlers,
) (func() error, error) {
	if err := requireChannel(channel); err != nil {
		return nil, err
	}
	if n.input.DatabaseURL == "" {
		n.local.mu.Lock()
		if n.local.listeners[channel] == nil {
			n.local.listeners[channel] = map[uint64]localListener{}
		}
		id := n.local.nextID
		n.local.nextID++
		n.local.listeners[channel][id] = localListener{handlers: handlers}
		n.local.mu.Unlock()
		return func() error {
			n.local.mu.Lock()
			defer n.local.mu.Unlock()
			delete(n.local.listeners[channel], id)
			return nil
		}, nil
	}
	listener := newPostgresListener(n.input.DatabaseURL, n.input.ApplicationName, channel, handlers)
	if err := listener.connect(ctx); err != nil {
		return nil, err
	}
	return listener.close, nil
}

// postgresListener holds one LISTEN connection outside any pool, reconnecting
// with doubling backoff until closed.
type postgresListener struct {
	databaseURL     string
	applicationName string
	channel         string
	handlers        ListenHandlers

	mu         sync.Mutex
	conn       *pgx.Conn
	closed     bool
	retryMs    time.Duration
	retryTimer *time.Timer
	done       chan struct{}
}

func newPostgresListener(
	databaseURL string,
	applicationName string,
	channel string,
	handlers ListenHandlers,
) *postgresListener {
	return &postgresListener{
		databaseURL:     databaseURL,
		applicationName: applicationName,
		channel:         channel,
		handlers:        handlers,
		retryMs:         time.Duration(listenRetryBaseMs) * time.Millisecond,
		done:            make(chan struct{}),
	}
}

func (l *postgresListener) connectConfig() (*pgx.ConnConfig, error) {
	config, err := pgx.ParseConfig(l.databaseURL)
	if err != nil {
		return nil, err
	}
	config.ConnectTimeout = time.Duration(listenConnectionTimeoutMs) * time.Millisecond
	if l.applicationName != "" {
		config.RuntimeParams["application_name"] = l.applicationName + "/listen"
	}
	return config, nil
}

func (l *postgresListener) connect(ctx context.Context) error {
	config, err := l.connectConfig()
	if err != nil {
		return err
	}
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return err
	}
	if _, err := connection.Exec(ctx, "LISTEN "+l.channel); err != nil {
		_ = connection.Close(ctx)
		return err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = connection.Close(context.WithoutCancel(ctx))
		return nil
	}
	l.conn = connection
	l.retryMs = time.Duration(listenRetryBaseMs) * time.Millisecond
	l.mu.Unlock()
	go l.read(context.Background(), connection)
	return nil
}

func (l *postgresListener) read(ctx context.Context, connection *pgx.Conn) {
	for {
		notification, err := connection.WaitForNotification(ctx)
		if err != nil {
			l.drop(ctx, connection)
			return
		}
		if notification.Channel == l.channel {
			l.handlers.OnNotify(notification.Payload)
		}
	}
}

func (l *postgresListener) drop(ctx context.Context, connection *pgx.Conn) {
	l.mu.Lock()
	if l.conn != connection {
		l.mu.Unlock()
		return
	}
	l.conn = nil
	closed := l.closed
	l.mu.Unlock()
	_ = connection.Close(context.WithoutCancel(ctx))
	if closed {
		return
	}
	l.scheduleReconnect()
}

func (l *postgresListener) scheduleReconnect() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	delay := l.retryMs
	l.retryTimer = time.AfterFunc(delay, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := l.connect(ctx); err != nil {
			l.mu.Lock()
			next := l.retryMs * 2
			if next > time.Duration(listenRetryMaxMs)*time.Millisecond {
				next = time.Duration(listenRetryMaxMs) * time.Millisecond
			}
			l.retryMs = next
			closed := l.closed
			l.mu.Unlock()
			if !closed {
				l.scheduleReconnect()
			}
			return
		}
		l.mu.Lock()
		closed := l.closed
		l.mu.Unlock()
		if closed {
			_ = l.close()
			return
		}
		l.handlers.OnReconnect()
	})
	l.mu.Unlock()
}

func (l *postgresListener) close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	if l.retryTimer != nil {
		l.retryTimer.Stop()
		l.retryTimer = nil
	}
	connection := l.conn
	l.conn = nil
	close(l.done)
	l.mu.Unlock()
	if connection != nil {
		return connection.Close(context.Background())
	}
	return nil
}
