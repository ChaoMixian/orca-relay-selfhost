package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const metadataRoot = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default"

var (
	serviceAccountEmailPattern = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.gserviceaccount\.com$`)
	identityTokenPattern       = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// MetadataClient reads the GCE metadata service.
type MetadataClient struct {
	Client *http.Client
	Root   string
}

var defaultMetadata = &MetadataClient{}

func (m *MetadataClient) client() *http.Client {
	if m != nil && m.Client != nil {
		return m.Client
	}
	return http.DefaultClient
}

func (m *MetadataClient) root() string {
	if m != nil && m.Root != "" {
		return m.Root
	}
	return metadataRoot
}

func (m *MetadataClient) text(path string) (string, error) {
	request, err := http.NewRequest(http.MethodGet, m.root()+"/"+path, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := m.client().Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("metadata request failed: %d", response.StatusCode)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// AccessToken returns the instance access token.
func (m *MetadataClient) AccessToken() (string, error) {
	body, err := m.text("token")
	if err != nil {
		return "", err
	}
	var parsed struct {
		AccessToken *string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return "", errors.New("metadata access token is missing")
	}
	if parsed.AccessToken == nil || len(*parsed.AccessToken) < 20 {
		return "", errors.New("metadata access token is missing")
	}
	return *parsed.AccessToken, nil
}

// ServiceAccountEmail returns the instance service account email.
func (m *MetadataClient) ServiceAccountEmail() (string, error) {
	email, err := m.text("email")
	if err != nil {
		return "", err
	}
	email = strings.TrimSpace(email)
	if !serviceAccountEmailPattern.MatchString(email) {
		return "", errors.New("metadata service account email is invalid")
	}
	return email, nil
}

// IdentityToken returns an identity token for the audience.
func (m *MetadataClient) IdentityToken(audience string) (string, error) {
	token, err := m.text("identity?audience=" + jsEncodeURIComponent(audience) + "&format=full")
	if err != nil {
		return "", err
	}
	if !identityTokenPattern.MatchString(token) {
		return "", errors.New("metadata identity token is invalid")
	}
	return token, nil
}
