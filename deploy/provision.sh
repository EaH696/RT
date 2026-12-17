#!/bin/sh
# One-shot provisioner (runs in the orchestrator image before the stack starts).
# Generates the demo signing material the appliance needs, idempotently:
#   /scope/scope.json  + /scope/trust.json   (signed demo scope + trusted pubkey)
#   /gateway/tokens.json + CONSOLE_TOKEN.txt  (a random console bearer token)
# Nothing here is committed to git — it's created in mounted volumes on first run.
# Replace the demo scope/token with real ones before any real engagement.
set -e
ENG="${RT_ENGAGEMENT:-JPN-SPA-2026}"

if [ ! -f /scope/scope.json ]; then
  echo "provision: generating signed demo scope for $ENG"
  rt scope new --engagement "$ENG" \
     --allow 10.0.0.0/24 --allow 203.0.113.0/24 --allow app.jpn.gov.my \
     --exclude 10.0.0.9/32 --file /scope/scope.json
  rt keygen --out /scope/operator --force
  rt scope sign --operator esmadi@hexalab.my --key /scope/operator.key --file /scope/scope.json
  python -c "import json;d=json.load(open('/scope/scope.json'));open('/scope/trust.json','w').write(json.dumps([d['public_key']],indent=2))"
else
  echo "provision: /scope/scope.json present — keeping it"
fi

if [ ! -f /gateway/tokens.json ]; then
  echo "provision: minting a console token"
  python - <<'PY'
import json, secrets
tok = "rt_" + secrets.token_urlsafe(24)
json.dump([{"token": tok, "operator": "esmadi@hexalab.my", "engagements": ["*"]}],
          open("/gateway/tokens.json", "w"), indent=2)
open("/gateway/CONSOLE_TOKEN.txt", "w").write(tok + "\n")
print("provision: console token written to deploy/gateway/CONSOLE_TOKEN.txt")
PY
else
  echo "provision: /gateway/tokens.json present — keeping it"
fi
echo "provision: done"
