# Capability Taxonomy

Use these exact tags in `requires` and `provides` so `scripts/chain_graph.py` can match primitive edges deterministically.

## Node Types (`node_type`)

| Value | Meaning | Default |
| --- | --- | --- |
| `vulnerability` | Security defect or weak control in the target | Yes |
| `gadget` | Intended program feature repurposed as a chain bridge (e.g. webhook tester, proxy route, export helper) | No |

Mark intended helpers explicitly as `"node_type": "gadget"` so reviewers can tell real bugs apart from normal features that merely enable escalation.

## Capability Tags

| Tag | Meaning | Typical Severity |
| --- | --- | --- |
| `anonymous_access` | Reachable without authentication | info |
| `leak_internal_id` | Exposes internal object, tenant, or account IDs | info / low |
| `leak_config_meta` | Exposes non-secret service layout, routes, or internal hostnames | info / low |
| `leak_session_token` | Exposes a usable session cookie, JWT, or API token | medium / high |
| `leak_secret` | Exposes credentials, signing keys, or service secrets | high |
| `open_redirect` | Forces client navigation to an attacker-chosen URL | low |
| `cors_credentialed_read` | Cross-origin script can read credentialed responses | medium |
| `ssrf_internal` | Sends server-side requests to internal/private network hosts | medium / high |
| `csrf_state_change` | Forces a victim browser to perform a state-changing request | low / medium |
| `xss_stored` | Executes script in a victim origin persistently | medium / high |
| `xss_reflected` | Executes script in a victim origin via crafted request | medium |
| `path_traversal` | Reads or writes files outside the intended directory | medium / high |
| `auth_bypass` | Reaches a protected route without valid identity proof | high |
| `account_takeover` | Acts as another user account persistently | high / critical |
| `admin_access` | Reaches privileged administrative functionality | high |
| `privilege_escalation` | Gains higher role or permissions than assigned | high / critical |
| `data_exfiltration` | Extracts bulk or sensitive protected data | high |
| `rce` | Executes arbitrary code or commands on the target | critical |

### Terminal (Impact) Capabilities

`chain_graph.py` treats these as terminal impact targets when selecting chains:
`auth_bypass`, `account_takeover`, `admin_access`, `privilege_escalation`, `data_exfiltration`, `rce`.

## Cumulative Preconditions & `entry_assumptions`

- A transition `A -> B` requires **at least one** tag in `A.provides` to match `B.requires` (causal step-to-step link).
- Additional tags in `B.requires` are checked against the **cumulative** capabilities provided by all earlier nodes in the chain.
- Any remaining unsatisfied tags are recorded in `entry_assumptions` in default mode, or cause the transition to be rejected when `--strict-and` is enabled.

## Trust-Boundary Levels

Use these standardized values for `boundary_from` and `boundary_to` (ordered low to high privilege):

| Rank | Level | Description |
| --- | --- | --- |
| 0 | `anonymous` | Unauthenticated external caller |
| 0 | `public` | Alias for public/unauthenticated ingress |
| 0 | `unauthenticated` | Alias for unauthenticated caller |
| 1 | `authenticated_user` | Standard logged-in user |
| 2 | `privileged_user` | Elevated tenant/moderator/support role |
| 2 | `internal_network` | Non-public network segment without admin auth |
| 3 | `internal_service` | Service-to-service trust zone |
| 4 | `admin_plane` | Administrative control plane |
| 5 | `system` | Underlying runtime/OS control |
| 5 | `host` | Host machine or container escape boundary |

## Tagging Rules

- Match exact spelling (`snake_case`); near-synonyms will not link.
- Keep `requires` minimal: list only prerequisites needed to execute the step.
- Do not add a terminal tag to `provides` unless that step truly yields the capability.
