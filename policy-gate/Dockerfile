# RT policy-gate — signed-scope authority. Pure Go, stdlib only.
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/rt-policy-gate .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/rt-policy-gate /usr/local/bin/rt-policy-gate
EXPOSE 8700
ENTRYPOINT ["/usr/local/bin/rt-policy-gate"]
# scope.json + trust.json are mounted at /scope by compose.
CMD ["-scope", "/scope/scope.json", "-trust", "/scope/trust.json", "-addr", ":8700"]
