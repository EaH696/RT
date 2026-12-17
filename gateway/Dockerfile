# RT gateway — authenticated edge (console + token auth + engagement routing).
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/rt-gateway .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/rt-gateway /usr/local/bin/rt-gateway
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/rt-gateway"]
# registry.json + tokens.json mounted at /cfg; console at /console (compose).
CMD ["-addr", ":8080", "-registry", "/cfg/registry.json", "-tokens", "/cfg/tokens.json", "-console", "/console/index.html"]
