# Aperture

[![ci](https://github.com/utkarsharmaofficial/Aperture/actions/workflows/ci.yml/badge.svg)](https://github.com/utkarsharmaofficial/Aperture/actions/workflows/ci.yml)
![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-4B5563)

A governed gateway for the [Model Context Protocol](https://modelcontextprotocol.io) (MCP), written
in Go. It puts many upstream MCP servers behind one OAuth 2.1 protected endpoint, and checks every
tool call on the way through.

An AI agent that connects straight to MCP servers holds their credentials, trusts whatever tool
descriptions they send, and leaves no record of what it did. Aperture sits in between:

- **Credentials stay in the gateway.** They are encrypted with KMS, and the agent never sees them.
- **Every call is authorized** by caller, tool and arguments with OPA policies.
- **Tool definitions are pinned.** A tool that changes after approval is blocked until it is reviewed.
- **Content is scanned both ways** for personal data, secrets and prompt injection.
- **Every call is audited before it runs.** Without an audit record there is no call.

[Try it](#try-it) · [Architecture](#architecture) · [Threats and controls](#threats-and-controls) ·
[Protocol support](#protocol-support) · [Policy](#policy) · [Admin API](#admin-api) ·
[Configuration](#configuration) · [Deploy to AWS](#deploy-to-aws) · [Tests](#tests) · [Limits](#limits)

## Try it

You need Docker, and the ports 17080, 17180 and 17900.

```sh
docker compose up -d --build
scripts/demo.sh
```

This starts the gateway with PostgreSQL, Keycloak and two upstream servers that misbehave on purpose.
The script then attacks each control. These are results from it, shortened:

| The demo | What the client gets |
|---|---|
| Looks up a customer | `Customer 42: Asha Rao, [REDACTED:email], [REDACTED:phone], card [REDACTED:card], plan gold` |
| Calls a tool that echoes the upstream credential | `called with Bearer [REDACTED:credential]` |
| Fetches a page with hidden instructions for the model | `Release notes [REDACTED:prompt_injection] Version 2 is faster.` |
| Refunds 5000 when the policy allows 100 | `crm__refund: amount must be a number up to 100` |
| Calls a tool whose description has changed | `crm__lookup_customer: the tool definition is awaiting review` |

It ends with an administrator approving the changed tool, and the audit entries of these calls:

```json
{"id":7,"clientId":"support-agent","action":"tools/call","server":"crm","tool":"lookup_customer",
 "decision":"deny","reason":"the tool definition is awaiting review","argsSha256":"1869d783..."}
```

Clean up with `docker compose down -v`.

## Architecture

```mermaid
flowchart TB
  C["MCP client"] -->|"access token for Aperture"| V
  subgraph gateway ["Aperture gateway"]
    V["1. Check token, pinned definition and OPA policy"] --> A["2. Write the audit record"]
    A --> X["3. Scan arguments, add the upstream credential"]
    S["4. Scan the result"]
  end
  X -->|"upstream credential"| M["Upstream MCP servers"]
  M --> S
  S -->|"redacted result"| C
  A --> DB[("PostgreSQL")]
  X <-->|"unwrap data key"| K["AWS KMS"]
  G["MCPServer resources in Git"] -->|ArgoCD| OP["Operator"] -->|"server registry"| V
```

The tools of all servers appear in one list, named `<server>__<tool>`. Gateway replicas keep their
shared state in PostgreSQL, so any replica can serve any request.

Upstream servers are registered as Kubernetes resources. The operator checks each `MCPServer` and
updates the gateway's registry.

## Threats and controls

| Threat | Control |
|---|---|
| Token passthrough | Only tokens issued for this gateway are accepted (audience check). The caller's token is never sent upstream |
| Confused deputy | Policy decides per caller, server, tool and arguments before the gateway uses its own credential |
| Leaked upstream credentials | Envelope encryption with one data key per server, wrapped by KMS and bound to the server's name. Clients never see a credential, even if the server echoes it. Redirects are not followed |
| Rug pull | The SHA-256 of each tool definition is pinned. A changed tool is hidden and blocked until an administrator approves the exact new digest |
| Prompt injection and data leaks | Results lose personal data, secrets, injection phrases and invisible characters. Arguments lose secrets, and optionally personal data |
| Session hijacking | Sessions are bound to the token's subject, and only their hashes are stored |
| Missing evidence | The audit record is written before the call. If that fails, the call does not happen |

Anything that goes wrong inside a check denies the call.

## Protocol support

MCP changed fundamentally in 2026-07-28: it dropped sessions, the initialize handshake and stream
resumption. Aperture speaks both eras, towards clients and towards upstream servers.

| | 2026-07-28 | 2025-11-25 and 2025-06-18 |
|---|---|---|
| Version | Checked on every request, in the header and `_meta` | Negotiated by `initialize` |
| State | None | Session in PostgreSQL |
| Lost connection | Cancels the call | The call goes on, and the client resumes with `Last-Event-ID`, on any replica |
| Upstream servers | Tried first | Fallback, with automatic session renewal |

Clients find the authorization server through
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) metadata: a request without a token gets a `401`
that points to it.

Aperture proxies **tools**. It does not proxy resources, prompts, sampling or elicitation, and it has
no stream for unsolicited server messages.

## Policy

Policies are [Rego](policies/authz.rego), evaluated in-process by OPA. The roles and limits are data
in [`policies/data.json`](policies/data.json):

```json
{
  "roles": {
    "support": { "allow": ["crm/lookup_*", "crm/refund", "docs/*"] },
    "contractor": { "allow": ["docs/*"], "deny": ["crm/*"] }
  },
  "limits": [
    { "resource": "crm/refund", "argument": "amount", "max": 100, "exempt_roles": ["finance", "admin"] }
  ]
}
```

- Nothing is allowed without a grant, and denials win over grants.
- Tools marked destructive need a role with `"destructive": true`.
- `tools/list` shows only what the caller may use.
- A changed policy is loaded within 10 seconds. A broken one is ignored and the previous version stays.

## Admin API

It needs a token with the `aperture:admin` scope. The Helm ingress does not expose it.

| Request | |
|---|---|
| `GET /admin/servers` | Registered upstream servers |
| `GET /admin/pins?status=quarantined` | Compare the approved and the new definition |
| `POST /admin/pins/{server}/{tool}/approve` | Body: `{"digest": "sha256:..."}` |
| `PUT /admin/credentials/{server}` | Body: `{"header": "Authorization", "value": "Bearer ..."}` |
| `DELETE /admin/credentials/{server}` | |
| `GET /admin/audit?limit=100` | Newest first |

## Configuration

The Helm chart sets these for you.

| Variable | Default | |
|---|---|---|
| `APERTURE_PUBLIC_URL` | required | External base URL. Tokens must be issued for `<url>/mcp` |
| `APERTURE_ISSUER` | required | OAuth issuer |
| `APERTURE_KMS_KEY_ID` | | Set either this or `APERTURE_MASTER_KEY` |
| `APERTURE_MASTER_KEY` | | 32 bytes in base64, for development without KMS |
| `APERTURE_DATABASE_URL` | empty | Empty keeps everything in memory |
| `APERTURE_DATABASE_IAM_AUTH` | `false` | Log in to RDS with IAM |
| `APERTURE_LISTEN` | `:8080` | |
| `APERTURE_JWKS_URL` | from the issuer | |
| `APERTURE_ROLES_CLAIM` | `roles` | Dotted path, such as `realm_access.roles` |
| `APERTURE_REGISTRY_FILE` | `/etc/aperture/registry/registry.json` | Written by the operator |
| `APERTURE_POLICY_DIR` | `/etc/aperture/policies` | |
| `APERTURE_CATALOG_TTL` | `30s` | How long tool definitions are cached |
| `APERTURE_ALLOWED_ORIGINS` | empty | Browser origins, comma-separated |
| `APERTURE_ALLOW_INSECURE_UPSTREAMS` | `false` | Permit `http://` upstream servers |

## Deploy to AWS

> **Status:** the Terraform code is validated and tested with a mocked provider. It has not been
> applied to a real AWS account yet. The Helm chart and the operator were tested on k3s.

[`deploy/terraform`](deploy/terraform) creates a VPC, an EKS cluster, a Multi-AZ RDS database with IAM
login, the KMS key, a role for the gateway's service account (IRSA), and the Route53 records with a
certificate.

1. Run `terraform apply` with `region`, `domain` and `zone_name`.
2. Install the AWS Load Balancer Controller, which Terraform does not set up.
3. Create the database user once, as the administrator:
   ```sql
   CREATE USER aperture;
   GRANT rds_iam TO aperture;
   GRANT CREATE, USAGE ON SCHEMA public TO aperture;
   ```
4. Build and push the `gateway` and `operator` images.
5. Save `terraform output -raw helm_values` as `values-prod.yaml`, add `issuer` and the images, and
   install `deploy/helm/aperture`, directly or with [ArgoCD](deploy/argocd/application.yaml).
6. Once the ingress has a load balancer, set `load_balancer` and apply Terraform again.

After that, adding an upstream server is a pull request with one resource:

```yaml
apiVersion: aperture.utkarsharmaofficial.in/v1alpha1
kind: MCPServer
metadata:
  name: crm
spec:
  url: https://crm.internal.example/mcp
  requiresCredential: true
```

New tools of such a server wait for approval unless `pinning` is `trust-on-first-use`.

## Tests

```sh
go test -race ./...                                                      # unit and end to end
go test -race -tags integration ./internal/store/ ./internal/operator/   # PostgreSQL and k3s, needs Docker
docker run --rm -v "$PWD/policies:/p:ro" openpolicyagent/opa:1.23.3-static test /p
(cd deploy/terraform && terraform init -backend=false && terraform test)
```

The [end-to-end tests](test/e2e) run the gateway against a real token issuer and attack each control in
the table above. They also cover stream resumption on another replica, redirects that try to steal a
credential, and one broken upstream server among working ones.

## Project layout

| Path | |
|---|---|
| `cmd/gateway`, `cmd/operator` | The two programs |
| `cmd/demo-upstream`, `scripts/demo.sh` | The demo |
| `internal/transport`, `internal/mcp` | Streamable HTTP for both protocol eras, message types |
| `internal/gateway` | The order of checks around each call |
| `internal/auth`, `internal/policy` | Token validation, OPA |
| `internal/credentials`, `internal/pins`, `internal/scan` | Credential broker, definition pinning, scanning |
| `internal/upstream`, `internal/registry` | Upstream client, list of servers |
| `internal/store` | PostgreSQL and in-memory storage |
| `internal/operator`, `api/v1alpha1` | Kubernetes operator and the `MCPServer` resource |
| `policies` | Rego policies and their tests |
| `deploy` | Terraform, Helm, ArgoCD and the local setup |

## Limits

- Injection detection uses patterns, so a new phrasing can get through. Policy and pinning do not
  depend on it. It can also remove harmless text that looks like an instruction.
- Redaction can make structured output differ from the tool's output schema.
- A changed definition is noticed when the cached one expires, after 30 seconds by default.
- All callers share one credential per upstream server.
- A rotated credential reaches other replicas within five minutes.
- `notifications/cancelled` works only on the replica that runs the call.
- The audit log has no retention policy.
