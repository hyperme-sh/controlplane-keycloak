package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRefreshWritesAtomicallyAndKeepsLastValidCredential(t *testing.T) {
	id := identity{header: "fixture", client: "client", principal: "role", tenant: "tenant"}
	host := "fixture.postgres.database.azure.com"
	claims := func(principal string, expiry time.Time) string {
		return "fixture." + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(
			`{"aud":%q,"oid":%q,"tid":%q,"exp":%d}`, resource, principal, id.tenant, expiry.Unix()))) + ".fixture"
	}
	passfile := filepath.Join(t.TempDir(), "pgpass")
	for _, scenario := range []struct {
		name, token string
		valid       bool
	}{
		{"valid", claims(id.principal, time.Now().Add(time.Hour)), true},
		{"foreign", claims("other", time.Now().Add(time.Hour)), false},
		{"expired", claims(id.principal, time.Now().Add(-time.Hour)), false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			before, _ := os.ReadFile(passfile)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-IDENTITY-HEADER") != id.header || r.URL.Query().Get("client_id") != id.client ||
					r.URL.Query().Get("resource") != resource {
					t.Error("unexpected managed identity request")
				}
				fmt.Fprintf(w, `{"access_token":%q}`, scenario.token)
			}))
			defer server.Close()
			id.endpoint = server.URL
			err := refresh(context.Background(), server.Client(), id, host, passfile)
			if (err == nil) != scenario.valid {
				t.Fatalf("unexpected refresh result for scenario %s", scenario.name)
			}
			value, err := os.ReadFile(passfile)
			if err != nil {
				t.Fatal(err)
			}
			expected := string(before)
			if scenario.valid {
				expected = host + ":6432:keycloak:keycloak_aca_runtime:" + scenario.token + "\n"
			}
			if string(value) != expected {
				t.Fatal("unexpected credential file")
			}
			info, err := os.Stat(passfile)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("credential file must have mode 0600")
			}
		})
	}
}
