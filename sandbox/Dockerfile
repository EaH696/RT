# RT sandbox — tool-execution ToolRunner (HTTP /run). The final image carries
# the tools the adapters shell out to. In production this image runs under a
# pinned (gVisor/Firecracker) runtime with egress locked to the policy-gate;
# the -dev flag here uses the in-process LocalRuntime (egress NOT pinned).
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/rt-sandbox .

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates openssh-client nmap \
    && rm -rf /var/lib/apt/lists/*
# Note: lynis / CIS-CAT are added here when you wire A6/A7 against real hosts.
COPY --from=build /out/rt-sandbox /usr/local/bin/rt-sandbox
EXPOSE 8800
ENTRYPOINT ["/usr/local/bin/rt-sandbox"]
# Dev stand-in: serve on :8800, egress proxy = policy-gate, creds dir mounted.
CMD ["-addr", ":8800", "-egress", "policy-gate:8700", "-creds", "/creds", "-dev"]
