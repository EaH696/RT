package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// echoRuntime returns a fixed stdout so we can assert the HTTP layer carries the
// adapter's report back to the caller unchanged.
type echoRuntime struct{ out string }

func (echoRuntime) Name() string     { return "echo" }
func (echoRuntime) Isolated() bool   { return true } // pretend isolated so non-gated runs
func (e echoRuntime) Run(_ context.Context, _ ContainerSpec) (ToolResult, error) {
	return ToolResult{ExitCode: 0, Stdout: e.out}, nil
}

func newTestServer(t *testing.T, out string) http.Handler {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "k"), []byte("SECRET"), 0o600)
	return NewServer(&Runner{
		Gate:     allowGate{true},
		Adapters: DefaultAdapters(),
		Runtime:  echoRuntime{out: out},
		Secrets:  DirSecretStore{Dir: dir},
	})
}

func TestServeRunReturnsReportStdout(t *testing.T) {
	srv := httptest.NewServer(newTestServer(t, "<xccdf>report</xccdf>"))
	defer srv.Close()

	body := `{"tool":"ciscat","target":"10.0.0.12","tier":"analysis",
	          "args":{"benchmark":"CIS_X","cred_ref":"k","user":"auditor"},"timeout_seconds":60}`
	resp, err := http.Post(srv.URL+"/run", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("want 200, got %d", resp.StatusCode)
	}
	var res ToolResult
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stdout, "xccdf") {
		t.Fatalf("report stdout not returned, got %+v", res)
	}
}

func TestServeRefusalIsConflict(t *testing.T) {
	// out-of-scope target -> gate denies -> 409 with the reason, not 500
	srv := httptest.NewServer(NewServer(&Runner{
		Gate: allowGate{false}, Adapters: DefaultAdapters(), Runtime: echoRuntime{},
	}))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/run", "application/json",
		strings.NewReader(`{"tool":"nmap","target":"10.9.9.9","tier":"recon"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("want 409 for a policy refusal, got %d", resp.StatusCode)
	}
}

func TestHealthz(t *testing.T) {
	srv := httptest.NewServer(newTestServer(t, ""))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("healthz want 200, got %d", resp.StatusCode)
	}
}
