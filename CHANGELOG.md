# Changelog

Notable changes per release. secwatch is pre-1.0; only the latest release gets
security fixes. Format loosely follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.16.0]

A live threat map on the home page, and a feed from your perimeter firewall.

### Added
- **Threat map home page.** Every attack is drawn as an arc from the attacker's
  location to yours. Choose Live (the last 15 minutes replayed in a minute), the
  last hour, or the last 24 hours. Alongside the map: top countries, most-targeted
  ports, a live feed, and the most active sources with location, provider and an
  AbuseIPDB link. Click a point for details. Fullscreen works, and so do all three
  themes. The previous status board (threat banner, category cards, traffic)
  moves below the map. New read-only endpoint: `GET /api/threatmap?window=live|1h|24h`.
- **Perimeter firewall feed (`firewall_log`).** A UDP syslog receiver for
  pfSense/OPNsense `filterlog` WAN blocks and Snort/Suricata alerts, stored in a
  new `fw_events` table (7-day retention, repeats coalesced). It is observation
  only: it never bans, alerts or feeds detection, because syslog is spoofable. It
  refuses to start without `allowed_senders`, binds to loopback unless told
  otherwise, and rate-limits. Setup: `docs/pfsense.md`.
- **Offline IP geolocation (`geoip`).** A small built-in MaxMind DB reader, so no
  new dependency. It downloads DB-IP Lite (CC BY 4.0, no account) monthly, or reads
  your own GeoLite2 files, which it never overwrites. The IP dossier now shows
  location, provider, firewall blocks, targeted ports and IDS signatures.
- **Fixed-rule inbound threat level** (LOW/MEDIUM/HIGH) with its reasons. Surge
  rules count distinct blocked addresses, not packets, so one chatty host (a port
  scanner, or a VPN relay retrying after a state reset) can't fake a wave. They
  compare against the host's own usual number and stay off until there are 3
  hours of history. IDS alerts follow the sensor's own priority: 1 is HIGH, 2 is
  MEDIUM, and 3 or lower is drawn on the map without raising the level, so routine
  protocol noise from a scanner doesn't hold the house at MEDIUM.
- **The firewall feed survives secwatch restarts.** pfSense's syslogd stops
  sending to a server that answered "port unreachable", which a restart could
  cause. A systemd socket unit can now hold the port (`deploy/systemd/
  secwatch-fwlog.socket`), and secwatch adopts it, so the port never closes and
  lines sent mid-restart are buffered.
- **Warning when the firewall feed goes silent** (`health_fwlog_silent`): raised
  when blocks stop for `firewall_log.silence_alert_minutes` (default 10), scaled
  to the feed's usual rate. The map footer shows it too.
- Your own addresses never appear on the map: trusted nets, the allowlist,
  `threat_map.hide_nets`, Cloudflare's edges and your WAN address are hidden.
- **Demo mode shows the threat map.** `python -m secwatch.demo` now seeds 24 hours
  of synthetic firewall blocks and IDS alerts with built-in locations, so the map
  draws offline: no GeoIP download, no firewall and no UDP port.

### Fixed
- **Full swap was reported on every poll.** `swap_exhausted` fired thousands of
  times a month at high severity on a host whose swap sat full and idle. It now
  reports once per episode and re-arms only after free swap recovers past twice the
  floor. Severity follows the swap-in rate (`kernwatch.swapin_mb_s`, default 1.0):
  idle parked pages are medium with no snapshot, pages being read back are high.
- **The swap advice was backwards.** It suggested `MemoryMax=`, which makes the
  kernel swap a unit out to hold the cap. It now names `MemorySwapMax=`, or
  restarting the largest holder, and warns that `MemoryMax=`/`MemoryHigh=` push
  into swap.
- **Kernel alerts showed up under EDGE.** `kern_*` rules now count under SYSTEM,
  and the SYSTEM card opens its events.
- **A dashboard fix could be hidden by the browser cache** until the next version
  bump. Static asset URLs now carry a hash of the files as well as the version.
- The Fullscreen button's icon is an inline SVG, so it no longer shows as an empty
  box on systems without the symbol font.

## [0.15.0]

Bans that work behind Cloudflare — and a ban list that is safe to enforce there.

### Fixed
- **Bans never matched visitors coming through Cloudflare.** Traefik's `ClientIP()`
  sees only the TCP peer, which behind a CDN is always the CDN's edge. On one host,
  banned addresses had every direct request refused and none of thousands through
  Cloudflare. The Traefik actuator can now also match the visitor address the CDN
  reports in a header (`ban.traefik.visitor_header: Cf-Connecting-Ip`). It uses
  separate routers, so the ClientIP routers are untouched. The pattern is anchored,
  case-insensitive and backslash-free, and the file is parsed back before it is
  written. A forged header can only get the forger blocked. Off by default; with it
  off, the file is byte-identical to before.
- **Scanners dodged bans by sending their own X-Forwarded-For.** Behind a trusted
  proxy, Traefik's `ClientHost` is the whole header (`"10.0.0.1,45.x.x.x"`), which is
  not a bannable address. secwatch now uses the rightmost element, the one the proxy
  wrote. The leftmost is client-controlled and would let anyone frame an address.
- **Cloudflare IPv6 could be banned.** The never-ban default listed only Cloudflare's
  IPv4 ranges, so 2a06:98c0:3600::103 (the address requests from Cloudflare Workers
  arrive from, shared by every Workers customer) got banned. IPv6 ranges added.
- **Switching a site to Cloudflare got search engines banned.** Crawlers keep the old
  DNS answer for hours, connect straight to the origin, and a Cloudflare-only
  allowlist refuses them with 403. Those refusals fed the "20 4xx in 60s" scan ban.
  Proxy-generated 403s on direct connections to routers that otherwise receive
  Cloudflare traffic no longer count toward it.

### Added
- **Verified search-engine crawlers are never auto-banned.** Reverse DNS must end in
  the engine's domain (`ban.crawler_domains`; Google, Bing, Apple, Yandex) and resolve
  back to the same address. The User-Agent is never trusted: scanners routinely
  rotate through Googlebot/Applebot/bingbot UAs. Lookups happen only when the UA
  claims a search engine, run with a 2s timeout, and are cached.
- **Protected addresses are never written to the edge**, even if a ban row for one
  exists (it predates an exemption, or arrived by another path): shared CDN edges,
  trusted networks, the never-ban allowlist and verified crawlers.

### Upgrade notes
- **Nothing changes unless you opt in.** With `ban.traefik.visitor_header` unset, the
  ban file is byte-identical to 0.14.0. The crawler and Cloudflare-IPv6 protections
  apply automatically.
- **Behind Cloudflare you need both** `visitor_header: Cf-Connecting-Ip` and Traefik
  trusting Cloudflare's forwarded headers (`forwardedHeaders.trustedIPs` with
  Cloudflare's IPv4 + IPv6 ranges, on every entrypoint Cloudflare reaches). Without
  the second, secwatch sees only Cloudflare addresses and bans nobody behind it. See
  README → "Behind Cloudflare".
- **Limits:** tested on Traefik v2.11; the Traefik ban file uses v2 names that v3
  renamed. nftables can't block visitors behind a CDN. nginx works if its `real_ip`
  module reads Cloudflare's header.

## [0.14.0]

Six weeks of running secwatch against a host with a real, unexplained hard-freeze
problem. Almost everything here came from the monitoring being *wrong* in
production — either silent when it should have spoken, or loud about nothing.

### Added
- **Swap-thrash freeze detection (PSI).** A box can freeze hard with no logs, no
  OOM kill and no panic: pages get evicted over days, then a burst wakes them all
  and the swap-in storm blocks every task — journald included, which is why such a
  freeze leaves no evidence. `MemAvailable` reads *healthy* throughout, so the
  existing memory check was blind to it. kernwatch now watches
  `/proc/pressure/memory` plus swap headroom, and names the processes holding swap.
- **RDAP egress enrichment.** `new outbound connection to 66.33.60.35` is a
  research project; `…(Vercel, Inc)` is a judgement you can make at a glance.
  Reverse DNS is empty for most CDN/PaaS space — exactly when you want to know who
  you're talking to. Uses outbound 443 to a public registry only: no inbound path,
  and no polling a DNS server in another network segment (a monitored host reaching
  *into* a trusted segment defeats the boundary it sits behind). Cached by netblock,
  so rotating CDN addresses cost one lookup rather than one per IP.

### Fixed
- **kernwatch alerts were silently lost for days.** `KernWatcher.run` handed the
  event loop's sqlite connection to `asyncio.to_thread`, so every `record()` and
  `engine.emit()` raised "SQLite objects created in a thread can only be used in
  that same thread" — swallowed by a blanket `except`. Detection worked perfectly
  and alerted nobody; a real swap-exhaustion condition was reported by an external
  bot instead. Blocking work now runs off-loop, every DB write stays on it.
- **The task supervisor paged for self-healing blips.** 179 CRITICAL alerts in 13
  days for a subsystem that was doing its job correctly the whole time. Root cause
  was `maintenance_task` opening a second sqlite connection and losing the write
  race; it now shares the loop's connection. The supervisor also only pages after
  repeated *consecutive* failures, and a healthy run resets the streak.
- **Memory-stall alerts fired on ~1 second of stall.** On a zram host, brief `full`
  pressure is the compressor working, not a freeze. The threshold predated zram and
  fired 22 times in 22 days — each amplified by the LLM analyst into a confident
  recommendation to restart production services. Now keys off *sustained* stall.

### Changed
- Alert thresholds throughout now distinguish **"this needs a human"** from **"a lot
  happened"**. That distinction, not more detection, was the difference between a
  monitor its operator trusted and one they'd learned to scroll past.

## [0.13.0]

### Added
- **Posture correlator.** Individually-trivial host changes (a new account, a new
  service, a new listener) can together mean "a remote-access platform was
  installed this week" — but they arrive days apart and each reads as noise. secwatch
  now correlates them and emits ONE synthesized alert naming the actual entities.
  Only clusters containing an identity/persistence change fire, so ordinary service
  and port churn stays quiet.
- **Background-task supervisor.** A crashed subsystem now restarts (capped
  exponential backoff) *and* emits a high-severity `task_died` event. Previously a
  transient fault could kill e.g. `maintenance` permanently, silently stopping ban
  expiry and edge reconciliation until someone restarted the service.

### Changed
- **Overview tiles show what needs YOU, not what happened.** High-severity events
  that were auto-banned/blocked are a defence success; showing them as CRITICAL
  taught you to ignore the board. Tiles now split handled vs unhandled and escalate
  only on unhandled — and name the rule that actually drove the state instead of
  the most frequent one (which could label a CRITICAL tile with a medium rule).
- Rule bucketing: `posture_shift`/`dropper`/`reverse_shell` were falling through to
  `edge`; `task_died` is `system` (secwatch's own subsystem, not the host).

## [0.12.0]

### Added
- **Dead-man's-switch (outbound heartbeat).** secwatch's own alerts can't fire if
  secwatch is *dead* (crash, hung box, pulled power). So it now pings an external
  monitor on an interval and lets the monitor alert on the ABSENCE of that ping —
  the inversion that actually catches a dead process. Point `monitoring.heartbeat_url`
  at an Uptime Kuma "Push" monitor or a healthchecks.io check. Healthy cycles ping
  `status=up`; a degraded self-check pings `status=down` (naming the broken check),
  so it also catches *alive-but-broken*. Off unless a URL is set. (`heartbeat.py`)
- **Fire-drill self-test.** A "Run fire drill" button (Settings) + `POST
  /api/selftest/firedrill` that exercises the real detect → enforce → restore chain
  on demand and reports each stage green/red — proof the pipeline works *right now*
  instead of hope. Injects a synthetic attack from TEST-NET `203.0.113.7` (RFC 5737,
  never a real host), confirms it reaches the edge and that live Traefik is up, then
  restores enforcement **byte-for-byte** — a self-test leaves zero footprint. Cleanup
  runs even if a stage raises. (`selftest.py`)

## [0.11.6]

### Changed
- **Repo hygiene for your infra.** secwatch writes a machine-managed ban file into
  your proxy's config dir; if that dir is a git repo, the per-ban rewrites would
  churn your history. The managed-file header now points to the fix (gitignore
  `secwatch-*.yml`), `secwatch.example.yaml` and the README document it, and
  secwatch's own runtime state stays under the already-gitignored `data/` so a
  clone-and-run never stages secrets. `.gitignore` also now covers `*.bak`.

### Fixed
- **Hermetic update tests.** `test_update.py` now forces `--no-sign` on its fixture
  tag, so the signature-refusal test stays correct when the host sets
  `tag.gpgsign=true` globally and passes in CI where there's no signing key.

## [0.11.5]

### Added
- **Social-preview card.** A 1280×640 branded card (`docs/brand/social-card.png` +
  source SVG) for GitHub's Social preview and link unfurls (Discord, Slack, X, …).

## [0.11.4]

### Added
- **A logo.** A shield-with-monitoring-pulse mark + the `secwatch_` terminal wordmark
  (cyan accent, matching the dashboard). Ships as `docs/brand/` SVGs (light + dark
  lockups, square mark), in the README header (theme-aware via `<picture>`), and as
  the dashboard favicon.

## [0.11.3]

### Added
- **Dashboard screenshots in the README** — hero overview + a "look inside" gallery
  (ban explainability, CVE/KEV, in-app settings) and the three themes (Ops / Terminal
  / Light). Captured from `--demo`, so entirely synthetic.

### Fixed
- **Demo mode is fully isolated from the live host.** `python -m secwatch.demo` started
  the full app, so it (a) ran the host collectors against the real box — writing real
  events (operator IP, hostnames, process cmdlines) into the demo DB — and (b) drove
  the real ban actuator, overwriting the live Traefik ban file with its seeded synthetic
  bans. Demo now forces `MODE=core` (no host collectors), `BAN_ACTUATOR=none` +
  `AUTOBAN=false` (never touches a real ban file), and starts from a fresh DB — strictly
  the seeded synthetic dataset.

## [0.11.1]

### Security
- **Signed releases.** Release tags are now GPG-signed by the maintainer. The public
  key ships in [`KEYS`](KEYS) (fingerprint in SECURITY.md); verify any release with
  `gpg --import KEYS && git verify-tag vX.Y.Z`. `update.verify_signature: true` makes a
  node refuse an unsigned/untrusted tag. `release.sh` signs the tag when a signing key
  is configured (it now is).

## [0.11.0]

### Added
- **Host hang/crash early-warning + self-heal (kernwatch).** Watches the kernel log
  for *any* fault class that precedes an unresponsive hang — IOMMU/DMA (`AMD-Vi`),
  MCE/EDAC, soft/hard lockups, rcu stalls, OOM, storage/nvme/ata errors, PCIe AER,
  thermal, NIC hangs, oops — plus resource precursors (root fs near-full, RAM
  exhaustion, runaway load with stuck-I/O procs, dangerous temps). Because a hard
  freeze can't be repaired live, the key action is a **forensic snapshot** captured
  the instant a high-severity precursor appears (top procs, D-state list, dmesg,
  temps, failed units) — so the next hang leaves a file instead of a black hole.
  Safe **auto-remediations** (disk cleanup, restart failed units) are **opt-in**
  (`kernwatch.autofix`, off by default); hardware faults get an **advisory** with the
  recommended fix. Everything — trigger, action, and a *did-it-resolve* re-check — is
  written to a `remediations` audit table and shown in a new **Self-heal** dashboard
  view (`/api/remediations`, `POST /api/remediations/snapshot`). Detection + snapshots
  on by default. Directly motivated by the real `AMD-Vi` freeze this platform hit.

## [0.10.1]

### Added
- **Inline ban / allowlist / mute in the Events rows.** Every event row now has
  one-click actions: **ban** or **allowlist** its IP, and **mute** — a *targeted*
  false-positive suppressor. A mute is scoped from the event: by IP, by host (e.g.
  silence `edge_silent` on a node that isn't really your edge proxy), or by an
  editable **detail substring** (e.g. your own `curl | bash` installer URL, so a
  `dropper` alert for your own tooling stops firing) — never the blunt whole-rule
  silence unless you choose it. Muted events are still recorded; they just don't
  alert. A **Suppression** card in Settings lists the allowlist + mutes and removes
  them. Endpoints: `GET /api/mutes`, `POST /api/mute`; check lives in
  `detect.Engine._event`.

## [0.10.0]

### Added
- **Demo mode (`python -m secwatch.demo`).** Seeds a throwaway DB with realistic
  synthetic activity (probes, brute force, a webshell, bans from several sources, a
  KEV CVE) and serves the dashboard — no config, no real logs — so anyone can see a
  populated secwatch in one command. Loopback + auth-off + a separate `demo.db`, and
  it never tails a real log. README "See it first" section; `docs/screenshots/` teed
  up for a hero shot + GIF.
- **Packaging.** A CI workflow builds + pushes a **multi-arch image** (amd64 + arm64)
  to **GHCR** (`ghcr.io/paco5687/secwatch`) on every release tag, and a
  **Proxmox LXC helper** (`deploy/proxmox-lxc.sh`) creates a Debian container and
  installs secwatch in it with one command on the PVE host. README documents both.
- **Ban transparency + a never-ban allowlist.** The IP drill-down now shows *why* an
  IP was banned (the rule/reason) and its **source** (this node / a named cluster peer
  / the community list), alongside the existing evidence trail (triggering events +
  traffic). New actions: **Unban + allowlist** (reverse a ban and never re-ban that
  IP) and a plain **Allowlist/Remove**. The allowlist is a runtime, dashboard-editable
  never-ban list (IP or CIDR) enforced in `ban.add`, so *any* source — local, cluster,
  or community — is refused for an allowlisted address. Kills the "will it lock me out
  of my own thing?" fear.
- **Alerts beyond Discord.** A notifier layer delivers alerts to **ntfy, Gotify,
  Telegram, and a generic webhook** as well as Discord — any number of targets via
  `alerting.targets`. Discord stays fully back-compatible (rich embeds; a bare
  webhook is an implicit target). Settings → Alerts has a **"Send test alert"** button
  that fires a test to every configured target and shows per-target results. A failing
  target never blocks the others.
- **Prometheus metrics + Grafana dashboard.** `GET /metrics` exposes a scrape
  snapshot — events (total + 24h by severity), high-severity count, active bans (and
  by source), CVE findings (by severity + KEV), log-source lag, and cluster peers —
  in native Prometheus text format (no new dependency). Gated by loopback / a bearer
  token (`metrics.token`) / an open-LAN dashboard, never unauthenticated on a public
  interface. Ships `deploy/grafana-dashboard.json` and a scrape example.
- **Supply-chain hardening for install + self-update.** Update now follows a
  **channel**: `stable` (default) tracks the latest signed release **tag** — a
  deliberate, verifiable version — instead of the bleeding-edge branch tip (`main`);
  it falls back to `main` until the repo has tags. `update.verify_signature` makes a
  node run `git verify-tag` and **refuse** an unsigned/untrusted release. `release.sh`
  now cuts a signed (or annotated) tag and publishes a GitHub Release with a source
  tarball + `SHA256SUMS`. SECURITY.md documents the full update trust model. The
  dashboard shows the active channel.
- **Automated test suite + CI.** A `pytest` suite in `tests/` covers the
  regression-prone core we'd been checking by hand: the fail-closed exposure guard
  (public→loopback, private→warn, safe configs), cluster HMAC auth (+ replay window),
  the roster (version storage/preservation, leaf exclusion), the fleet-update campaign
  state machine, leaf ban reshare, and `self_update` git fast-forward. A GitHub
  Actions workflow runs ruff + pytest on Python 3.11–3.13 plus a boot/`/healthz`
  smoke test on every push and PR. CI badge in the README.

## [0.9.6]

### Added
- **Change a node's role from the dashboard.** The Cluster → *Manage cluster* card now
  has a peer/leaf selector, so you can flip a node between peer and leaf without SSHing
  in to edit config. It persists to the node's config (visible to the CLI and dashboard
  alike — no env-vs-config split) and applies live; restart to fully settle a
  peer↔leaf switch. (Enrollment already persisted the role chosen at "Add device"
  time; this covers changing it afterward.)

## [0.9.5]

### Fixed
- **A leaf's bans now reliably reach the cluster.** Peers converge bans two ways
  (push *and* being pulled from); a **leaf** can't be pulled from, so its bans went
  out by one-shot push only — and that push was fire-and-forget, so a transient
  failure silently dropped the ban (worst on an internet-facing edge box, whose bans
  matter most). A leaf now also **re-pushes its full locally-originated blocklist**
  on boot and every Nth gossip cycle (`cluster.leaf_reshare_every`, default 10) —
  idempotent, so peers skip what they already hold. Also propagates bans that predate
  a restart (the in-memory outbox starts empty).

## [0.9.4]

### Fixed
- **The fail-closed guard no longer crash-loops a homelab node.** In 0.9.1–0.9.3 a
  node bound to `0.0.0.0` with no dashboard password (a legitimate trusted-LAN setup)
  would *refuse to start* after updating — turning a running monitor into a boot
  loop. The guard is now network-aware: it force-protects only a **public** interface
  (falls back to `127.0.0.1`, stays up, not exposed) and merely **warns** on a
  private LAN (`10.x`/`192.168.x`/`172.16.x`). It never exits. Set a password or
  `SECWATCH_NO_AUTH=1` to silence the warning. If your cluster nodes were stuck
  restarting, updating to this release brings them back automatically.

## [0.9.3]

### Added
- **Unreachable-peer detection.** When a cluster peer is in the roster but this node
  can't reach its `:8931`, the Cluster view now shows a **warning banner** (and marks
  the node card "unreachable — connection refused / timed out") with step-by-step fix
  instructions: check the service is listening on a LAN address, and open the port to
  the cluster subnet with a ready-to-paste `ufw` rule. Previously such peers silently
  showed "offline" with no explanation. The overview also reports *why* (the
  connection error) per node.

### Docs
- README + Cluster wiki: a **Networking** section — peers must reach each other on
  `:8931`, open it to the cluster subnet only (not the internet), leaves need no
  inbound rule — plus an "unreachable peer" troubleshooting walkthrough.

## [0.9.2]

### Added
- **Updates work on standalone nodes too** — the *Software updates* card now also
  lives on the **Settings** page, so a node that isn't in a cluster has a place to
  check for and apply updates (previously it was only on the Cluster page).
- **Version badges in the cluster view** — each node shows its running version, with
  an "update available ⬆" marker when it's behind the newest node in the fleet.
  Versions propagate via node identity / roster gossip (leaves included, refreshed on
  their event push).

## [0.9.1]

### Security
- **Fail closed on unauthenticated exposure.** secwatch now refuses to start if it
  would serve the dashboard on a non-loopback interface (e.g. `0.0.0.0`) with no
  password set. Opt out for a trusted-LAN/behind-a-proxy deployment with
  `SECWATCH_NO_AUTH=1` or `auth.allow_insecure: true`; binding
  `SECWATCH_HOST=127.0.0.1` is exempt. This closes a footgun on the
  clone-and-run-by-hand path (the installer already set a password).

### Added
- `SECURITY.md` (private disclosure policy), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  and this changelog.

## [0.9.0]

### Added
- **In-app self-update + one-click fleet updates.** Cluster → *Software updates*
  shows running vs. latest version and updates a node in place (`git pull` +
  restart). From a peer, *Update entire fleet* pushes the update to every peer and
  leaf (leaves pull it on their next sync). `update.auto` for scheduled updates;
  `update.allow_remote` to pin a node.

## [0.8.0]

### Added
- **Host OS CVE scanning (no Docker required).** Trivy binary scans the host's
  installed OS packages, in addition to running container images. Reports only
  fixable HIGH/CRITICAL by default (`cve.ignore_unfixed`), cross-referenced with the
  CISA KEV list. `cve.scan_host` toggle.

## [0.7.0] – [0.7.11]

### Added
- **Peer-to-peer cluster (no hub):** explicit join with a shared secret, HMAC-signed
  inter-node requests, ban gossip (a hit on one hardens all), federated read, and a
  push-only *leaf* role for exposed boxes.
- **In-app cluster setup** and **RMM-style device enrollment** — an *Add device*
  one-liner (`curl … install.sh?token=… | sudo sh`) that installs and auto-joins.

### Changed
- **Onboarding hardened for public use:** a true one-liner installer that installs
  dependencies and auto-starts the systemd service with zero prompts; portable
  pinned Python via `uv` (host Python version no longer matters); pinned dependency
  set for reproducible installs.

### Fixed
- Numerous installer/venv edge cases (missing `ensurepip`, broken venv recovery,
  sudo password prompt handling, cluster-URL auto-detection on enrollment).

## [0.6.0]

### Added
- **In-app Settings page** — edit commonly-tuned config from the dashboard; secrets
  encrypted at rest; most settings apply live.

## [0.5.0]

### Added
- **First-class hosted LLM support** — point the optional analyst at any
  OpenAI-compatible endpoint (local Ollama/vLLM or a remote API).

## [0.4.x] and earlier

Foundational releases: edge detection + auto-ban, multi-log-source support, host &
EDR-lite (persistence, process/egress), file-integrity (webshell/canary), CVE
awareness (container images), the themeable dashboard, Discord alerting with
noise-quieting, standalone dashboard auth, and the first-run installer.
