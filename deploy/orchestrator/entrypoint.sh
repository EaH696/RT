#!/bin/sh
# Orchestrator container entrypoint: seed a demo engagement on first boot, then
# run the console API (`rt serve`) that the gateway proxies to. Idempotent — an
# existing engagement under /engagements is left untouched.
set -e
ENG="${RT_ENGAGEMENT:-JPN-SPA-2026}"
STORE="/engagements/$ENG/.rt"

if [ ! -f "$STORE/engagement.json" ]; then
  echo "rt: seeding demo engagement $ENG"
  mkdir -p "/engagements/$ENG"
  rt --store "$STORE" init --engagement "$ENG" \
     --objective "Security Posture Assessment (SPA) for JPN (demo)" \
     --scope /scope/scope.json
  rt --store "$STORE" finding \
     "The .env file is served from the web root, leaking DB and JWT secrets." \
     -k vuln --target app.jpn.gov.my --title "Exposed .env file disclosing secrets" \
     -d severity=critical -d cvss=9.8 \
     -d "cvss_vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" \
     -d "owasp=OWASP A05:2021" -d cwe=CWE-538 \
     -d "affected=https://app.jpn.gov.my/.env" \
     -d "impact=Full compromise of the app and its data." \
     -d "remediation=Remove .env from web root; rotate DB password and JWT secret." || true
  rt --store "$STORE" ingest --tool lynis  --report /seed/lynis.dat  --target 10.0.0.5 || true
  rt --store "$STORE" ingest --tool ciscat --report /seed/ciscat.xml --target 10.0.0.5 || true
else
  echo "rt: engagement $ENG already present — skipping seed"
fi

echo "rt: serving multi-engagement console API on 0.0.0.0:8070 (operators can create new engagements)"
exec rt serve-multi --engagements-dir /engagements --host 0.0.0.0 --port 8070 \
     --operator esmadi@hexalab.my --operator-key /scope/operator.key
