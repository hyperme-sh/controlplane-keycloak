package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const resource = "https://ossrdbms-aad.database.windows.net"

var (
	postgresHost = regexp.MustCompile(`^[a-z0-9-]+\.postgres\.database\.azure\.com$`)
	jwt          = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

type identity struct {
	endpoint, header, client, principal, tenant string
}

func refresh(ctx context.Context, httpClient *http.Client, id identity, host, passfile string) error {
	endpoint, err := url.Parse(id.endpoint)
	if err != nil || endpoint.Scheme != "http" || endpoint.Host == "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" || id.header == "" ||
		id.client == "" || id.principal == "" || id.tenant == "" || !postgresHost.MatchString(host) {
		return errors.New("invalid Keycloak managed identity configuration")
	}
	query := url.Values{"api-version": {"2019-08-01"}, "resource": {resource}, "client_id": {id.client}}
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return errors.New("invalid Keycloak identity request")
	}
	request.Header.Set("X-IDENTITY-HEADER", id.header)
	response, err := httpClient.Do(request)
	if err != nil {
		return errors.New("Keycloak identity request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Keycloak identity endpoint returned HTTP %d", response.StatusCode)
	}
	var payload struct {
		Token string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&payload); err != nil {
		return errors.New("invalid Keycloak identity response")
	}
	if !jwt.MatchString(payload.Token) {
		return errors.New("invalid Keycloak PostgreSQL token format")
	}
	body, err := base64.RawURLEncoding.DecodeString(strings.Split(payload.Token, ".")[1])
	if err != nil {
		return errors.New("invalid Keycloak PostgreSQL token payload")
	}
	var claims struct {
		Audience  string `json:"aud"`
		Principal string `json:"oid"`
		Tenant    string `json:"tid"`
		Expiry    int64  `json:"exp"`
	}
	if err := json.Unmarshal(body, &claims); err != nil || strings.TrimSuffix(claims.Audience, "/") != resource ||
		claims.Principal != id.principal || claims.Tenant != id.tenant || claims.Expiry <= time.Now().Add(time.Minute).Unix() {
		return errors.New("unexpected Keycloak PostgreSQL token claims")
	}
	return replacePassword(passfile, fmt.Sprintf("%s:6432:keycloak:keycloak_aca_runtime:%s\n", host, payload.Token))
}

func replacePassword(passfile, contents string) error {
	file, err := os.CreateTemp(filepath.Dir(passfile), ".pgpass-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := io.WriteString(file, contents)
	if err = errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), passfile)
}

func run() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)

	host := os.Getenv("KEYCLOAK_POSTGRES_HOST")
	id := identity{os.Getenv("IDENTITY_ENDPOINT"), os.Getenv("IDENTITY_HEADER"),
		os.Getenv("KEYCLOAK_IDENTITY_CLIENT_ID"), os.Getenv("KEYCLOAK_IDENTITY_PRINCIPAL_ID"), os.Getenv("KEYCLOAK_IDENTITY_TENANT_ID")}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	directory, err := os.MkdirTemp("", "keycloak-postgres-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	passfile := filepath.Join(directory, "pgpass")
	if err = refresh(ctx, client, id, host, passfile); err != nil {
		return err
	}

	cmd := exec.Command("/opt/keycloak/bin/kc.sh", "start", "--spi-connections-jpa--quarkus--migration-strategy=validate")
	cmd.Env = append(os.Environ(), "PGPASSFILE="+passfile,
		"KC_DB_URL=jdbc:postgresql://"+host+":6432/keycloak?sslmode=verify-full&sslrootcert=/etc/pki/tls/certs/ca-bundle.crt")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err = cmd.Start(); err != nil {
		return err
	}
	exit := make(chan error, 1)
	go func() { exit <- cmd.Wait() }()

	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case err = <-exit:
			return err
		case sig := <-signals:
			if err = cmd.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return err
			}
			timer := time.NewTimer(25 * time.Second)
			defer timer.Stop()
			select {
			case err = <-exit:
				return err
			case <-timer.C:
				_ = cmd.Process.Kill()
				return <-exit
			}
		case <-ticker.C:
			if err = refresh(ctx, client, id, host, passfile); err != nil {
				log.Print("Keycloak PostgreSQL credential renewal failed")
			}
		}
	}
}

func main() {
	// Fixtures and non-ACA deployments supply explicit Keycloak CLI arguments.
	// With no arguments keep the managed-identity ACA startup contract.
	if len(os.Args) > 1 {
		const kc = "/opt/keycloak/bin/kc.sh"
		log.Fatal(syscall.Exec(kc, append([]string{kc}, os.Args[1:]...), os.Environ()))
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
