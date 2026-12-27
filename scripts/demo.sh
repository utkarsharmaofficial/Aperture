#!/usr/bin/env bash
# Shows each control against the local setup. Start it with:
#   docker compose up -d --build && scripts/demo.sh
set -euo pipefail

gateway=http://localhost:17080
issuer=http://localhost:17180/realms/aperture

until curl -sf "$issuer/.well-known/openid-configuration" >/dev/null && curl -sf "$gateway/readyz" >/dev/null; do sleep 1; done

token() { # client secret scope
  curl -sf "$issuer/protocol/openid-connect/token" -u "$1:$2" -d grant_type=client_credentials -d "scope=$3" |
    sed -E 's/.*"access_token":"([^"]+)".*/\1/'
}
agent=$(token support-agent support-secret mcp:tools)
admin=$(token aperture-admin admin-secret aperture:admin)

call() { # tool arguments
  curl -s "$gateway/mcp" -H "Authorization: Bearer $agent" -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/call' -H "Mcp-Name: $1" ${3:+-H "$3"} -d @- <<JSON
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"$1","arguments":$2,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
JSON
  echo
}
admin() { curl -s -H "Authorization: Bearer $admin" "$@"; }
title() { printf '\n== %s\n' "$*"; }

title "Without a token the gateway says where to get one"
curl -s -o /dev/null -D - -X POST "$gateway/mcp" | grep -i www-authenticate

title "An administrator stores the CRM credential, encrypted"
admin -X PUT "$gateway/admin/credentials/crm" -d '{"value":"Bearer crm-upstream-secret"}' -w 'HTTP %{http_code}\n'

title "Personal data is redacted"
call crm__lookup_customer '{"customer_id":"42"}'

title "The upstream credential does not reach the client"
call crm__lookup_debug '{}'

title "Prompt injection is removed"
call docs__fetch '{"page":"release-notes"}'

title "Policy limits refunds to 100"
call crm__refund '{"amount":50}'
call crm__refund '{"amount":5000}'

title "Rug pull: the upstream server changes a tool description"
curl -s -X POST http://localhost:17900/rugpull
sleep 2
call crm__lookup_customer '{"customer_id":"42"}'
digest=$(admin "$gateway/admin/pins?status=quarantined" | sed -E 's/.*"observedDigest":"([^"]+)".*/\1/')
echo "quarantined definition: $digest"

title "The administrator reviews and approves it"
admin -X POST "$gateway/admin/pins/crm/lookup_customer/approve" -d "{\"digest\":\"$digest\"}" -w 'HTTP %{http_code}\n'
call crm__lookup_customer '{"customer_id":"42"}'

title "The last entries of the audit log"
admin "$gateway/admin/audit?limit=3"
