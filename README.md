# kuma-probe-flux

Probes in other countries for [Uptime Kuma](https://github.com/louislam/uptime-kuma) on the Flux
network, and the helper that registers them. One image, `runonflux/kuma-probe-flux`, two roles:

- **`ROLE=helper`**: a component of the Uptime Kuma app (runonflux.com/apps/uptime-kuma), next
  to Kuma on all three of its nodes. It registers the owner's probe apps with Kuma. It also checks
  the owner's monitors from its own node.
- **`ROLE=probe`**: a separate one-component app, deployed in the countries the owner picks. It
  copies the owner's monitors and reports each result to a push monitor in Kuma.

## How a probe registers

1. The probe asks the helper on Kuma's nodes to register it (`POST /register`, with its app name
   and public key).
2. The helper accepts only when all of these hold, each checked against the Flux network:
   - the request comes from a node the probe app runs on;
   - the probe app has the same owner as the Kuma app;
   - the key is the one served on the probe app's own port on that node. Apps on a node share its
     IP, so a neighbour app cannot pass for the probe.
3. The helper creates a group `Probe · <country city> · <id>` in Kuma, with one push monitor per
   copied monitor. Its answer (targets and push tokens) is sealed to the probe's key with X25519,
   HKDF and AES-256-GCM.
4. The probe runs each check at the monitor's own interval. It pushes to Kuma's public address,
   which comes from the Kuma app's name, never from the answer. It registers again every ten
   minutes, so new monitors are picked up.

**Never copied:** a monitor that carries a credential (basic auth, headers, body, client
certificates, a proxy, OAuth, or `user:password` in the URL).

**What the helper may change:** it logs in to Kuma as the owner with a token signed from Kuma's own
database, read from a copy. It only creates its own groups and monitors, tagged in their
description, and it never deletes anything.

**Supported checks:** `http`, `keyword`, `port`, `ping` and `dns`. JSON query monitors are skipped:
without their expression a probe could report UP where Kuma reports DOWN.

## Environment

| Variable | Role | |
|---|---|---|
| `ROLE` | both | `helper` or `probe` (default) |
| `KUMA_APP` | both | the Uptime Kuma app's name |
| `PROBE_APP` | probe | this probe app's name |
| `KUMA_INTERNAL` | helper | Kuma inside the app's network, `http://fluxuptimekuma_<app>:3001` |
| `KUMA_DATA` | helper | Kuma's data folder mounted read-only (`/kuma`, mount `0:/kuma`) |
| `LISTEN_PORT` | both | container port, `8080` |

Public ports are drawn at deploy, so neither side takes them from the environment. Both read them
from the app's registered spec (the component on this image).

## Tests

- `npm test`: unit tests.
- `bash tests/image-test.sh <image>`: Uptime Kuma 2, the helper, a probe and a stand-in for the
  Flux API, run in Docker. It needs `jq`.

The workflow runs both. On `main` it pushes `latest` and the version in `VERSION`. That needs the
repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.
