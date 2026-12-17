# RT sandbox — tool-execution ToolRunner (HTTP /run). The final image carries
# the tools the adapters shell out to. In production this image runs under a
# pinned (gVisor/Firecracker) runtime with egress locked to the policy-gate;
# the -dev flag here uses the in-process LocalRuntime (egress NOT pinned).
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/rt-sandbox .
# nuclei — web-app / CVE scanner (A4). GOTOOLCHAIN=auto lets Go fetch the newer
# toolchain nuclei needs. If the build can't fetch it, install a stub so the
# core stack still deploys (nuclei just reports unavailable at runtime).
RUN GOTOOLCHAIN=auto go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    || (mkdir -p /go/bin && printf '#!/bin/sh\necho "nuclei not installed in this image" >&2; exit 127\n' > /go/bin/nuclei && chmod +x /go/bin/nuclei)

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates openssh-client nmap lynis \
    && rm -rf /var/lib/apt/lists/*
# Note: CIS-CAT (A7, license-gated) is added here when you wire it; lynis (A6)
# and nuclei (A4) ship in this image.
COPY --from=build /out/rt-sandbox /usr/local/bin/rt-sandbox
COPY --from=build /go/bin/nuclei /usr/local/bin/nuclei
# Pre-fetch nuclei templates at build so the first scan doesn't stall; falls back
# to a runtime fetch if the network is unavailable during build.
RUN nuclei -update-templates >/dev/null 2>&1 || true
EXPOSE 8800
ENTRYPOINT ["/usr/local/bin/rt-sandbox"]
# Dev stand-in: serve on :8800, egress proxy = policy-gate, creds dir mounted.
CMD ["-addr", ":8800", "-egress", "policy-gate:8700", "-creds", "/creds", "-dev"]
