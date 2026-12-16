package main

import (
	"os"
	"path/filepath"
)

// Secret resolution for authenticated adapters. The orchestrator passes a
// credential *reference* (cred_ref) in a ToolRequest; the Runner resolves it to
// a real file on the host through a SecretStore and tells the runtime to mount
// it read-only at credsDir/<ref>. The secret VALUE never travels in args, argv,
// logs, findings, or the audit trail — only the reference and the mounted path.

// SecretMount is one resolved credential the runtime must expose to the tool.
type SecretMount struct {
	Ref    string // sanitized reference (matches the adapter's credsDir/<ref>)
	Source string // path to the secret on the host
	Dest   string // path the tool reads it from (credsDir/<ref>)
}

// SecretStore resolves a credential reference to a source path on the host.
// ok=false means the reference is unknown — the Runner then fails CLOSED.
type SecretStore interface {
	Resolve(ref string) (source string, ok bool)
}

// DirSecretStore resolves references against a single directory of secret files
// (e.g. SSH keys, CIS-CAT cert files), one file per reference. The reference is
// sanitized and the resolved path is confined to Dir, so a traversal reference
// cannot escape it.
type DirSecretStore struct{ Dir string }

func (d DirSecretStore) Resolve(ref string) (string, bool) {
	san := safeToken(ref)
	if san == "" || d.Dir == "" {
		return "", false
	}
	base, err := filepath.Abs(d.Dir)
	if err != nil {
		return "", false
	}
	p := filepath.Join(base, san)
	// Confinement: the resolved path must stay directly inside Dir.
	if filepath.Dir(p) != base {
		return "", false
	}
	info, err := os.Stat(p)
	if err != nil || info.IsDir() {
		return "", false
	}
	return p, true
}
