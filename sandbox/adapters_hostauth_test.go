package main

import (
	"strings"
	"testing"
)

// The secret value must never appear in argv — only the mounted path does.
func assertNoSecretLeak(t *testing.T, argv []string) {
	t.Helper()
	for _, a := range argv {
		if strings.Contains(a, "PRIVATE KEY") || strings.Contains(a, "password=") {
			t.Fatalf("argv appears to contain a secret: %q", a)
		}
	}
}

func countElem(argv []string, want string) int {
	n := 0
	for _, a := range argv {
		if a == want {
			n++
		}
	}
	return n
}

func TestLynisTargetIsDiscreteElementAndReportToStdout(t *testing.T) {
	argv, err := lynisAdapter{}.Argv(ToolRequest{
		Target: "10.0.0.5",
		Args:   map[string]string{"cred_ref": "jpn-host-key", "user": "auditor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if countElem(argv, "10.0.0.5") != 1 {
		t.Fatalf("target must appear once as its own argv element, got %v", argv)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, credsDir+"/jpn-host-key") {
		t.Fatalf("expected mounted key path in argv, got %v", argv)
	}
	if !strings.Contains(joined, "lynis audit system") || !strings.Contains(joined, "cat /tmp/rt-lynis") {
		t.Fatalf("remote command must run lynis and cat its report to stdout, got %v", argv)
	}
	assertNoSecretLeak(t, argv)
}

func TestLynisRequiresCredAndUser(t *testing.T) {
	if _, err := (lynisAdapter{}).Argv(ToolRequest{Target: "10.0.0.5"}); err == nil {
		t.Fatal("lynis must refuse without a cred_ref")
	}
	if _, err := (lynisAdapter{}).Argv(ToolRequest{
		Target: "10.0.0.5", Args: map[string]string{"cred_ref": "k"},
	}); err == nil {
		t.Fatal("lynis must refuse without a user")
	}
}

func TestCredRefRejectsPathTraversal(t *testing.T) {
	argv, err := lynisAdapter{}.Argv(ToolRequest{
		Target: "10.0.0.5",
		Args:   map[string]string{"cred_ref": "../../etc/shadow", "user": "auditor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range argv {
		if strings.Contains(a, "..") || strings.Contains(a, "/etc/shadow") {
			t.Fatalf("cred_ref traversal not neutralized: %q", a)
		}
	}
}

func TestCiscatRequiresBenchmark(t *testing.T) {
	if _, err := (ciscatAdapter{}).Argv(ToolRequest{
		Target: "10.0.0.5",
		Args:   map[string]string{"cred_ref": "k", "user": "auditor"},
	}); err == nil {
		t.Fatal("ciscat must refuse without a benchmark id")
	}
}

func TestCiscatTargetIsPositionalNotInterpolated(t *testing.T) {
	argv, err := ciscatAdapter{}.Argv(ToolRequest{
		Target: "10.0.0.12",
		Args: map[string]string{
			"benchmark": "CIS_Ubuntu_Linux_22.04_LTS", "cred_ref": "jpn-cert", "user": "auditor",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if argv[0] != "sh" || argv[1] != "-c" {
		t.Fatalf("ciscat must run under sh -c, got %v", argv)
	}
	script := argv[2]
	// target must be referenced as the positional $1, not interpolated literally
	if !strings.Contains(script, "host=$1") {
		t.Fatalf("target must be the shell positional $1, got script %q", script)
	}
	if strings.Contains(script, "10.0.0.12") {
		t.Fatalf("target must NOT be interpolated into the script, got %q", script)
	}
	if countElem(argv, "10.0.0.12") != 1 {
		t.Fatalf("target must be passed once as a positional argv element, got %v", argv)
	}
	if !strings.Contains(script, "cert="+credsDir+"/jpn-cert") {
		t.Fatalf("remote props must reference the mounted cert path, got %q", script)
	}
	if !strings.Contains(script, "CIS_Ubuntu_Linux_22.04_LTS") {
		t.Fatalf("benchmark id must be in the command, got %q", script)
	}
	assertNoSecretLeak(t, argv)
}

func TestHostAuthAdaptersRegistered(t *testing.T) {
	m := DefaultAdapters()
	for _, name := range []string{"lynis", "ciscat"} {
		if _, ok := m[name]; !ok {
			t.Fatalf("adapter %q not registered in DefaultAdapters", name)
		}
	}
}
