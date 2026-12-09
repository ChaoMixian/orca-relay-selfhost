package main

// Port of cloud/apps/push/src/providers/apns/apns-http2-transport.ts using
// net/http with HTTP/2 over TLS.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"
)

// ApnsRequest is one APNs HTTP/2 request.
type ApnsRequest struct {
	Host    string
	Path    string
	Headers map[string]string
	Body    string
}

// ApnsTransport performs one APNs request.
type ApnsTransport func(request ApnsRequest) (*ApnsResponse, error)

type apnsHTTP2Transport struct {
	client *http.Client
}

// CreateApnsHTTP2Transport caches HTTP/2 sessions per host until socket loss;
// net/http keeps long-lived connections per origin.
func CreateApnsHTTP2Transport() *apnsHTTP2Transport {
	transport := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	return &apnsHTTP2Transport{client: &http.Client{Transport: transport}}
}

// Close releases idle HTTP/2 connections.
func (t *apnsHTTP2Transport) Close() {
	t.client.CloseIdleConnections()
}

// Do performs one request.
func (t *apnsHTTP2Transport) Do(request ApnsRequest) (*ApnsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(APNSRequestTimeoutMs)*time.Millisecond)
	defer cancel()
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://"+request.Host+request.Path, bytes.NewReader([]byte(request.Body)))
	if err != nil {
		return nil, err
	}
	for key, value := range request.Headers {
		httpRequest.Header.Set(key, value)
	}
	httpRequest.Header.Set("content-type", "application/json")
	httpRequest.Host = request.Host
	response, err := t.client.Do(httpRequest)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	return &ApnsResponse{
		Status:       response.StatusCode,
		Body:         string(body),
		RetryAfterMs: ProviderRetryAfter(response.Header.Get("retry-after"), time.Now().UnixMilli()),
	}, nil
}
