package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// captureRuntime records the ContainerSpec it is handed, so we can assert the
// Runner resolved credentials and egress ports correctly.
type captureRuntime struct{ spec ContainerSpec }

func (c *captureRuntime) Name() string   { return "capture" }
func (c *captureRuntime) Isolated() bool { return true }
func (c *captureRuntime) Run(_ context.Context, spec ContainerSpec) (ToolResult, error) {
	c.spec = spec
	return ToolResult{Stdout: "ok"}, nil
}

func credStore(t *testing.T, ref string) SecretStore {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ref), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	return DirSecretStore{Dir: dir}
}

func TestRunnerResolvesCredRefIntoMount(t *testing.T) {
	cap := &captureRuntime{}
	r := &Runner{
		Gate: allowGate{true}, Adapters: DefaultAdapters(),
		Runtime: cap, Secrets: credStore(t, "jpn-host-key"),
	}
	_, err := r.Run(context.Background(), ToolRequest{
		Tool: "lynis", Target: "10.0.0.5", Tier: TierAnalysis,
		Args: map[string]string{"cred_ref": "jpn-host-key", "user": "auditor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cap.spec.Secrets) != 1 {
		t.Fatalf("expected one resolved secret mount, got %v", cap.spec.Secrets)
	}
	m := cap.spec.Secrets[0]
	if m.Dest != credsDir+"/jpn-host-key" {
		t.Fatalf("mount Dest must match the adapter's path, got %q", m.Dest)
	}
	if filepath.Base(m.Source) != "jpn-host-key" {
		t.Fatalf("mount Source must point at the stored secret, got %q", m.Source)
	}
}

func TestRunnerFailsClosedOnUnknownCredRef(t *testing.T) {
	r := &Runner{Gate: allowGate{true}, Adapters: DefaultAdapters(),
		Runtime: &captureRuntime{}, Secrets: credStore(t, "real-key")}
	_, err := r.Run(context.Background(), ToolRequest{
		Tool: "lynis", Target: "10.0.0.5", Tier: TierAnalysis,
		Args: map[string]string{"cred_ref": "WRONG", "user": "auditor"},
	})
	if err == nil {
		t.Fatal("an unresolvable cred_ref must fail closed")
	}
}

func TestRunnerFailsClosedWhenNoSecretStore(t *testing.T) {
	r := &Runner{Gate: allowGate{true}, Adapters: DefaultAdapters(), Runtime: &captureRuntime{}}
	_, err := r.Run(context.Background(), ToolRequest{
		Tool: "lynis", Target: "10.0.0.5", Tier: TierAnalysis,
		Args: map[string]string{"cred_ref": "k", "user": "auditor"},
	})
	if err == nil {
		t.Fatal("a cred_ref with no configured secret store must fail closed")
	}
}

func TestRunnerPopulatesEgressPorts(t *testing.T) {
	cap := &captureRuntime{}
	r := &Runner{Gate: allowGate{true}, Adapters: DefaultAdapters(),
		Runtime: cap, Secrets: credStore(t, "k")}
	// lynis -> SSH/22
	_, err := r.Run(context.Background(), ToolRequest{
		Tool: "lynis", Target: "10.0.0.5", Tier: TierAnalysis,
		Args: map[string]string{"cred_ref": "k", "user": "auditor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cap.spec.EgressPorts) != 1 || cap.spec.EgressPorts[0] != 22 {
		t.Fatalf("lynis must request egress TCP/22, got %v", cap.spec.EgressPorts)
	}
	// ciscat winrm -> 5985/5986
	_, err = r.Run(context.Background(), ToolRequest{
		Tool: "ciscat", Target: "10.0.0.6", Tier: TierAnalysis,
		Args: map[string]string{"cred_ref": "k", "user": "auditor",
			"benchmark": "CIS_Win", "proto": "winrm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cap.spec.EgressPorts) != 2 || cap.spec.EgressPorts[0] != 5985 {
		t.Fatalf("ciscat/winrm must request 5985/5986, got %v", cap.spec.EgressPorts)
	}
}
