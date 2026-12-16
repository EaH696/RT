package main

import (
	"flag"
	"log"
	"net/http"
)

// rt-sandbox entry point. With -addr it serves the HTTP ToolRunner the
// orchestrator calls (see server.go); otherwise it prints the scaffold note.
//
// The runtime seam is real: in production, construct the Runner with a pinned
// (gVisor/Firecracker) ContainerRuntime and the egress-proxy address, so every
// tool runs with its network locked to the policy-gate. See docs/EGRESS.md.
func main() {
	addr := flag.String("addr", "", "serve the HTTP ToolRunner on this address (e.g. 127.0.0.1:8800)")
	egress := flag.String("egress", "", "egress proxy host:port tools must be pinned to (policy-gate)")
	creds := flag.String("creds", "", "directory of credential files resolved by cred_ref (authenticated adapters)")
	dev := flag.Bool("dev", false, "allow the non-isolated LocalRuntime (development only — egress NOT pinned)")
	flag.Parse()

	// Production wiring (once the pinned runtime lands on the host):
	//   Runtime: PinnedRuntime{Kind: "gvisor"}, EgressProxy: *egress
	r := &Runner{
		Adapters:        DefaultAdapters(),
		Runtime:         LocalRuntime{},
		EgressProxy:     *egress,
		AllowUnisolated: *dev,
	}
	if *creds != "" {
		r.Secrets = DirSecretStore{Dir: *creds}
	}

	if *addr == "" {
		log.Println("rt-sandbox: no -addr given; not serving. Pass -addr 127.0.0.1:8800 to run the ToolRunner.")
		return
	}
	if *dev {
		log.Println("rt-sandbox: WARNING running with -dev (LocalRuntime, egress NOT pinned) — gated tiers still refused")
	}
	log.Printf("rt-sandbox: ToolRunner on http://%s  (/run, /healthz)", *addr)
	log.Fatal(http.ListenAndServe(*addr, NewServer(r)))
}
