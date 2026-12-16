package main

// server.go — the HTTP seam the orchestrator calls to run a tool. The proto
// (proto/rt.proto) defines a gRPC ToolRunner; until stubs are generated this
// stdlib HTTP+JSON endpoint carries the same contract, matching RT's
// "HTTP+JSON over stdlib so the core has no runtime dependency" design. Swap to
// gRPC later without touching the Runner or the adapters.
//
//	POST /run      ToolRequest(JSON) -> ToolResult(JSON)
//	GET  /healthz  -> "ok"
//
// The report a host-assessment adapter emits comes back in ToolResult.Stdout;
// the orchestrator's rt.parsers turns it into findings.

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// runRequest is the wire form of a ToolRequest. Timeout is seconds on the wire
// (not Go's ns Duration) so the JSON is language-neutral for the Python client.
type runRequest struct {
	Tool           string            `json:"tool"`
	Target         string            `json:"target"`
	Args           map[string]string `json:"args"`
	Tier           string            `json:"tier"`
	Confirmed      bool              `json:"confirmed"`
	TimeoutSeconds int               `json:"timeout_seconds"`
}

func (h *runHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
		return
	}
	if r.URL.Path != "/run" || r.Method != http.MethodPost {
		writeJSON(w, http.StatusNotFound, ToolResult{Err: "not found"})
		return
	}
	var in runRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, ToolResult{Err: "invalid JSON body"})
		return
	}
	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout+5*time.Second)
	defer cancel()

	res, err := h.runner.Run(ctx, ToolRequest{
		Tool:      in.Tool,
		Target:    in.Target,
		Args:      in.Args,
		Tier:      RiskTier(in.Tier),
		Confirmed: in.Confirmed,
		Timeout:   timeout,
	})
	if err != nil {
		// A refusal (scope/tier/unknown tool) is a 409, not a 500: it is a
		// correct, expected decision the caller must see verbatim.
		writeJSON(w, http.StatusConflict, ToolResult{Err: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type runHandler struct{ runner *Runner }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// NewServer builds the HTTP mux for a Runner.
func NewServer(runner *Runner) http.Handler {
	return &runHandler{runner: runner}
}
