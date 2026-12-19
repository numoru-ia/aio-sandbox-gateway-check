# aio-sandbox-gateway-check

Reviews deployment files and nginx configs, **offline**, for three things:

1. **AIO Sandbox** ([agent-infra/sandbox](https://github.com/agent-infra/sandbox)) images affected by
   [CVE-2026-147579](https://nvd.nist.gov/vuln/detail/CVE-2026-147579): adding `?x=.json` to a
   protected GET path skips the API key and gives a shell with passwordless `sudo` inside the
   container. No fixed 1.x image exists.
2. **Gateway ports published on every interface** (`8080:8080` instead of `127.0.0.1:8080:8080`).
3. The **bug class** behind that CVE in any nginx config: a `map` keyed on `$request_uri` (which
   includes the query string) with a regex exemption anchored on a file extension.

It only reads files. It never connects to a sandbox, a registry or any other service, and it
contains no exploit.

Companion to the Numoru article
[«El sandbox donde corren tus agentes de IA puede abrirle la puerta a cualquiera»](https://numoru.com/en/contributions/sandbox-agentes-ia-abierto-sin-parche).

## Why

- AIO Sandbox is an "All-in-One Sandbox for AI Agents that combines Browser, Shell, File, MCP and
  VSCode Server in a single Docker container" (6.4k stars on 2026-12-19).
- The [reporter's write-up](https://github.com/Teycir/agent-infra-sandbox-auth-bypass/blob/82d477de12fd8fbc888f04a92bc1f30d61d6e705/README.md)
  shows the gateway map in 1.11.0:
  `map "$request_method:$request_uri" $target_workflow { … "~*^GET:.+\.(js|css|…|json|…)$" @proxy_without_auth; }`.
  `$request_uri` carries the arguments, so `/v1/file/download?path=/etc/passwd&x=.json` is routed
  without authentication, and the daemon behind it does not re-check the key. Demonstrated on
  1.11.0: file download, the WebSocket shell (`/v1/shell/ws`) and `sudo` to root in the container.
  POST routes still return 401. Host compromise is not claimed.
- [VulnCheck](https://www.vulncheck.com/advisories/aio-sandbox-through-1.11.0-authentication-bypass-via-nginx-api-key-gateway)
  published it on 2026-12-08 as CVE-2026-147579, CVSS 4.0 9.3, "AIO Sandbox through 1.11.0".
- On 2026-12-19: `ghcr.io/agent-infra/sandbox:latest` had the same digest as `1.11.0`
  (`sha256:6328d7fd…`); the follow-up [issue #261](https://github.com/agent-infra/sandbox/issues/261)
  was open with no reply; the repository has no security policy; commits since the report are
  documentation. The docs describe an `aiod`-based 2.x line (images on a Volcengine registry) whose
  daemon checks the key itself on exact paths. **We did not test 2.x.**

## What it checks

| Rule | Severity | What |
|---|---|---|
| `aio-1x-vulnerable` | high | `ghcr.io/agent-infra/sandbox` untagged / `latest` / any 1.x tag, or a 1.x mirror tag |
| `gateway-published` | high | container port 8080 published on a non-loopback address, in a file that uses the image |
| `request-uri-extension-exemption` | high | nginx `map` on `$request_uri` with an extension-anchored regex routed to a no-auth target |
| `request-uri-extension-exemption` | warn | same regex, value doesn't read like "no auth" |
| `request-uri-anchored-exemption` | warn | end-anchored regex over `$request_uri` routed to a no-auth target |
| `aio-unpinned`, `aio-digest-only`, `aio-unknown-tag` | warn | can't tell which release it is: pin a version |
| `no-api-key` | warn | the file uses the image and sets neither `SANDBOX_API_KEY` nor `AIO_API_KEY` |
| `aio-2x` | info | 2.x line; not verified by this tool |
| `map-on-request-uri` | info | any `map` keyed on `$request_uri` |

## Usage

```sh
go install github.com/numoru-ia/aio-sandbox-gateway-check/cmd/aio-sandbox-gateway-check@latest

# Your infra repos: compose files, Kubernetes manifests, Dockerfiles, scripts, nginx configs
aio-sandbox-gateway-check ./infra ./deploy

# CI: exit 2 on any high finding
aio-sandbox-gateway-check -ci .
aio-sandbox-gateway-check -json . > findings.json
```

If you run AIO Sandbox 1.x: keep port 8080 reachable only from the agent that drives it (loopback
or a private network), put your own authenticating proxy in front if anything else needs it, and
plan the move to a release where the fix is confirmed. A key alone does not protect 1.11.0.

## Limits

- Line-based on purpose, so it reads any text file. Port findings are per file: in a file with
  several services a port of another service can be reported; the line number tells you which.
  Kubernetes `Service`/`Ingress` exposure and `published:`/`target:` long syntax are not resolved.
- The tag classification is what public sources showed on 2026-12-19. The CVE record says
  "through 1.11.0"; the reporter tested 1.11.0 only.
- The nginx check is a heuristic over `map` blocks; it does not evaluate `if`, `location` regexes
  or Lua.

## Development

```sh
gofmt -l . && go vet ./... && go test -race ./... && go build -o bin/ ./cmd/... && ./examples/demo.sh
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
