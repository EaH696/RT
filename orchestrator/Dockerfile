# RT orchestrator — stdlib-only Python core + the `rt` CLI (incl. `rt serve`,
# the operator console API the gateway proxies to).
FROM python:3.11-slim
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir .
# The deploy mounts an entrypoint that seeds a demo engagement then runs
# `rt serve`; by itself the image is just the CLI.
ENTRYPOINT ["rt"]
CMD ["--help"]
