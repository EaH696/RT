package main

import (
	"fmt"
	"strings"
)

// Authenticated host-assessment adapters (CIS Benchmark / A6–A7 in the JPN SPA).
//
// Unlike nmap/nuclei — network probes that reach the target over the wire —
// Lynis and CIS-CAT are AUTHENTICATED assessors: they log into the host and
// audit its configuration against a benchmark. Three invariants are enforced:
//
//  1. Credentials never travel in req.Args (they would leak into logs, the
//     ToolResult, and findings). The caller passes a credential *reference*
//     ("cred_ref"); the sandbox mounts the matching secret read-only at
//     credsDir/<ref> and the adapter references ONLY that path.
//  2. The target comes ONLY from req.Target (policy-gate authorized). It is
//     passed as a discrete argv element (ssh host) or a shell *positional*
//     ($1), never interpolated into a shell string — so a target can never
//     inject shell. Only credential/user/benchmark tokens (already restricted
//     to [A-Za-z0-9._-] by safeToken) are interpolated.
//  3. The adapter makes the tool emit its MACHINE-READABLE report to STDOUT, so
//     it rides back in ToolResult.Stdout and rt.parsers can turn it into typed
//     findings with no out-of-band file retrieval. This is what lets the loop
//     close: run -> ToolResult.Stdout -> `rt ingest`/`rt assess` -> graph.
//
// Transport: both run as an authenticated session to the target, so the egress
// proxy must permit TCP/22 (SSH) — or 5985/6 (WinRM) for CIS-CAT on Windows —
// to the in-scope target. That is a policy-gate/egress concern, not argv.
//
// Tier: read-only config audit -> ANALYSIS (non-gated). If you want an operator
// to confirm authenticated host access, create the task at exploit/post tier
// and the runner's existing gate applies with no change here.

const credsDir = "/run/rt/creds" // read-only mount of resolved cred_ref secrets
const reportDir = "/run/rt/out"  // in-sandbox scratch for assessor report files

// safeToken allows only characters that cannot break out of an argv element or
// a shell word (no spaces, quotes, ';', '/', '$', '..'). Used for the
// credential reference, remote username, benchmark id, and option values.
func safeToken(s string) string {
	ok := func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
	}
	out := strings.Map(func(r rune) rune {
		if ok(r) {
			return r
		}
		return -1
	}, s)
	return strings.ReplaceAll(out, "..", "") // defuse any surviving traversal
}

func credPath(req ToolRequest) (string, error) {
	ref := safeToken(req.Args["cred_ref"])
	if ref == "" {
		return "", fmt.Errorf("needs a non-empty cred_ref (handle to a mounted key/cert)")
	}
	return credsDir + "/" + ref, nil
}

// --------------------------------------------------------------------------- //
// Lynis — open-source host audit. Runs ON the host, so RT drives it over SSH:
// a non-interactive, key-only session that runs the audit, then cats the
// machine-readable report file back over the same channel -> our stdout. Lynis
// must be installed on the target (operational prerequisite).
// --------------------------------------------------------------------------- //

type lynisAdapter struct{}

func (lynisAdapter) Name() string { return "lynis" }

func (lynisAdapter) Argv(req ToolRequest) ([]string, error) {
	if req.Target == "" {
		return nil, fmt.Errorf("lynis: empty target")
	}
	key, err := credPath(req)
	if err != nil {
		return nil, fmt.Errorf("lynis: %w", err)
	}
	user := safeToken(req.Args["user"])
	if user == "" {
		return nil, fmt.Errorf("lynis: a remote `user` is required for the SSH session")
	}
	// Remote command: audit quietly, print the report to stdout, clean up.
	// Contains no target (ssh already targets the host), only safe tokens.
	lynis := "lynis audit system --quick --no-colors"
	if group := safeToken(req.Args["test_group"]); group != "" {
		lynis += " --tests-from-group " + group
	}
	remote := lynis + " --report-file /tmp/rt-lynis-$$.dat >/dev/null 2>&1; " +
		"cat /tmp/rt-lynis-$$.dat; rm -f /tmp/rt-lynis-$$.dat"
	return []string{
		"ssh", "-i", key,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=15",
		"-l", user,
		req.Target, // authorized target only — a discrete argv element
		remote,
	}, nil
}

// --------------------------------------------------------------------------- //
// CIS-CAT — the CIS Benchmark assessor. Pro Assessor does the remote connection
// itself (SSH/WinRM) from the sandbox; it writes an XCCDF report to reportDir,
// which we cat to stdout. Primary tool for the SPA's explicit "CIS Benchmark".
//
// NOTE: Assessor-CLI flags are version-specific (targets Pro Assessor v4).
// Verify against the CIS-CAT build in your sandbox image.
// --------------------------------------------------------------------------- //

type ciscatAdapter struct{}

func (ciscatAdapter) Name() string { return "ciscat" }

func (ciscatAdapter) Argv(req ToolRequest) ([]string, error) {
	if req.Target == "" {
		return nil, fmt.Errorf("ciscat: empty target")
	}
	benchmark := safeToken(req.Args["benchmark"])
	if benchmark == "" {
		return nil, fmt.Errorf("ciscat: a `benchmark` id is required (e.g. CIS_Ubuntu_Linux_22.04_LTS)")
	}
	cert, err := credPath(req)
	if err != nil {
		return nil, fmt.Errorf("ciscat: %w", err)
	}
	user := safeToken(req.Args["user"])
	if user == "" {
		return nil, fmt.Errorf("ciscat: a remote `user` is required")
	}
	proto := "ssh"
	if safeToken(req.Args["proto"]) == "winrm" {
		proto = "winrm"
	}
	// The target is the shell positional $1 (never interpolated). All other
	// interpolated values are safeToken-restricted. Report -> stdout.
	script := fmt.Sprintf(
		"Assessor-CLI.sh -b benchmarks/%s.xml "+
			"-rp \"protocol=%s;host=$1;user=%s;cert=%s\" "+
			"-rd %s -nts -x >/dev/null 2>&1; "+
			"cat %s/*xccdf*results*.xml 2>/dev/null || cat %s/*.xml 2>/dev/null",
		benchmark, proto, user, cert, reportDir, reportDir, reportDir,
	)
	return []string{"sh", "-c", script, "rt-sandbox", req.Target}, nil
}

// EgressPorts: Lynis audits over SSH, so the proxy must allow TCP/22.
func (lynisAdapter) EgressPorts(ToolRequest) []int { return []int{22} }

// EgressPorts: CIS-CAT connects over SSH (Linux) or WinRM (Windows).
func (ciscatAdapter) EgressPorts(req ToolRequest) []int {
	if safeToken(req.Args["proto"]) == "winrm" {
		return []int{5985, 5986}
	}
	return []int{22}
}

// HostAuthAdapters registers the authenticated host-assessment tools.
func HostAuthAdapters() []Adapter {
	return []Adapter{lynisAdapter{}, ciscatAdapter{}}
}
