# Connecting pfSense (firewall blocks + Snort/Suricata) to the threat map

secwatch's home page draws every attack on a world map. Without a firewall feed
it shows what secwatch itself caught at your reverse proxy (probes, scans,
floods). Connect your perimeter firewall and it also shows **every inbound
connection the firewall blocked** and **every IDS alert from the internet**,
usually thousands a day.

Everything on the map was already blocked by the firewall. It shows where the
knocking comes from. It does not show intrusions.

## How it works

```
pfSense ──syslog (UDP)──▶ secwatch :5514 ──▶ fw_events table ──▶ /api/threatmap ──▶ map
            filterlog + snort/suricata         (7 days, coalesced)     (+ offline GeoIP)
```

No Loki, Alloy, n8n or cloud service. secwatch receives the syslog itself,
geolocates offline, and draws the map.

## 1. Tell secwatch to listen

In `secwatch.yaml` (YAML-only, by design. The Settings page can't change it):

```yaml
firewall_log:
  enabled: true
  listen: "192.168.1.10:5514"       # this host's IP on the firewall's side
  allowed_senders: ["192.168.1.1"]  # the firewall's IP on that network
  # interfaces: [igb0]              # optional: only blocks on the WAN interface
```

- `listen` defaults to `127.0.0.1:5514`. Turning the feed on without choosing an
  interface exposes nothing. Use a port above 1024 so secwatch doesn't need root.
- Datagrams from any address not in `allowed_senders` are dropped unread. With
  an empty list the listener **refuses to start**.

Restart secwatch. The map footer then shows `Firewall feed udp … · nothing
received yet`.

## 2. Open the port on the secwatch host

Allow the firewall's address (only that address) to reach the port. With ufw:

```bash
sudo ufw allow from 192.168.1.1 to any port 5514 proto udp comment 'pfSense syslog → secwatch'
```

## 3. Point pfSense at it

**Status → System Logs → Settings**, under *Remote Logging Options*:

1. Tick **Enable Remote Logging**.
2. **Source Address**: *Default (any)* uses the interface facing each log server,
   or pick the interface facing the secwatch host. Either way, the address
   secwatch sees must be in `allowed_senders`.
3. **IP Protocol**: IPv4.
4. **Remote log servers**: `192.168.1.10:5514`. pfSense takes up to three, so an
   existing log server can stay. Contents and source address apply to all of them.
5. **Remote Syslog Contents**: tick **Firewall Events**. For Snort/Suricata alerts
   also tick **System Events** (or **Everything**). secwatch ignores lines it
   doesn't understand.
6. Save.

Either *Log Message Format* works: BSD (RFC 3164) or syslog (RFC 5424).

**Make sure blocks are logged.** On the same page, *Log firewall default blocks*
→ tick **Log packets matched from the default block rules in the ruleset**. The
default deny rule produces most of the map. Your own block rules show up only
if their *Log* option is ticked.

### Snort / Suricata

In the package's interface settings, enable **Send Alerts to System Log**. Alerts
look like:

```
snort[…]: [1:2402000:6788] ET DROP Dshield Block Listed Source [Classification: Misc Attack] [Priority: 2] {TCP} 45.x.x.x:54321 -> 203.0.113.7:443
```

Each appears as an orange **IDS** arc and lands in the per-IP details
(signature, classification). The map's threat level follows the alert's own
priority: **priority 1** sets HIGH, **priority 2** sets MEDIUM, and priority 3
or lower (protocol oddities, "Not Suspicious Traffic") is drawn but doesn't
change the level.

**Where to run it.** Snort sees packets before the firewall rules do. On the WAN
it alerts on everything the firewall is about to drop anyway, and the map
already shows that as blocks. Run it on the interface your exposed server sits
on instead. Then an alert means the traffic actually reached the server.

**Testing it.** From a machine behind that interface, fetch a page over plain
HTTP that echoes `uid=0(root)` back, for example
`curl 'http://httpbin.org/anything?test=uid=0(root)'`. Rule 1:2100498 ("id check
returned root") fires in both directions within seconds.

## 4. Check it

- The map footer turns green: `Firewall feed … · last log 4s ago`.
- KPI tiles appear: *Blocked · 1h*, *Blocked · 24h*, *IDS alerts · 24h*.
- `GET /api/threatmap` returns `firewall.received`, `firewall.rejected_sender`
  and `firewall.dropped` counters. A rising `rejected_sender` means packets
  arrive from an address that isn't in `allowed_senders` (often pfSense using a
  different source interface than you expected).

## 5. Keep the feed alive across secwatch restarts

pfSense's syslogd gives up on a remote server when a send fails. If a log line
arrives in the half second secwatch is restarting, the host answers "port
unreachable", and pfSense **stops sending to secwatch until syslogd is
restarted**. Firewall logs arrive about once a second, so a restart is enough to
trigger it. Rarer lines, such as Snort alerts, often keep arriving, which hides it.

**Fix it now:** on pfSense, **Status → Services → syslogd → restart**. Re-saving
*Status → System Logs → Settings* also restarts it.

**Prevent it (systemd):** let a socket unit hold the port, so it stays bound
while secwatch restarts. Lines sent mid-restart wait in the kernel buffer.
`deploy/systemd/secwatch-fwlog.socket` is a ready unit with install steps. secwatch
picks the socket up by itself, logs `socket held by systemd across restarts` at
start, and `/api/threatmap` reports `firewall.socket: systemd` instead of `own`. While the
socket is active, a log line arriving when secwatch is stopped starts it again,
so to stop secwatch for good, stop both units.

**Get told when it happens:** secwatch warns (`health_fwlog_silent`, high, sent
to your alert channel) when the firewall's blocks stop for
`firewall_log.silence_alert_minutes` (default 10). It scales the wait to the
feed's usual rate, so a quiet WAN isn't flagged for a normal gap. The map
footer turns amber with the same hint. It watches blocks only: IDS alerts come in
bursts with long, normal gaps.

## What's kept, what's dropped

| Kept | Dropped |
| --- | --- |
| `filterlog` **block**, direction **in**, source is a **public** address | passes, outbound blocks, blocks between your own VLANs (private sources) |
| Snort / Suricata alerts | DHCP, DNS, VPN and other log lines |

Repeats of the same source/port/protocol within a 5-second flush are stored as
one row with a count. Rows are kept `retention_days` (default 7).

## Your own devices never appear

Like any public IP, your phone on mobile data or your VPN provider's exit can
trip the WAN block rules. Hidden from the map:

- `network.trusted_nets` and the never-ban allowlist
- `threat_map.hide_nets` (add your mobile carrier's or VPN's egress range here)
- Cloudflare's edge ranges (`ban.exempt_nets`)
- your own WAN address (learned from the blocks themselves)

## Where "home" is

By default, home is the GeoIP location of the WAN address the blocks were aimed
at (city-level at best). To pin it, set:

```yaml
threat_map:
  home: {lat: 41.88, lon: -87.63, label: Home}
```

Rounded coordinates are plenty.

## Threat level (fixed rules, not AI)

Computed over the last hour:

| Level | When |
| --- | --- |
| **HIGH** | a priority-1 IDS alert from the internet, **or** addresses blocked ≥ 4× the usual number per hour and ≥ 250 |
| **MEDIUM** | a priority-2 IDS alert (or one with no priority), **or** addresses blocked ≥ 2× usual and ≥ 100, **or** a high-severity edge detection from a source that isn't banned |
| **LOW** | background scanning only, including priority-3+ IDS alerts |

Surges count distinct blocked addresses, not packets. A single host can send
thousands of packets: a port scanner, or a VPN relay retrying after you reset
the firewall's states. That isn't a wave of attackers. A real wave comes from
many new addresses at once. "Usual" is the average per hour over the rest of the
last 24h. Surge rules stay off until the feed has 3 hours of history. Without
that, a normal first day would look like a surge.

## Security model

- **Observation only.** Syslog is unauthenticated UDP: anyone who can spoof the
  firewall's source address on your network can inject lines. So nothing from
  this feed bans, alerts or reaches the detection engine. The worst a forged line
  can do is draw a dot. (A feed that could ban would let a spoofed packet ban
  your own users.)
- The listener reads only from `allowed_senders`, caps datagram size, rate-limits
  (`max_rate`, default 500/s), and bounds memory between flushes.
- Geolocation is offline (DB-IP Lite or MaxMind GeoLite2 `.mmdb`). Attacker
  addresses are never sent to a third-party lookup API. The "AbuseIPDB" links
  open in your browser only when you click one.

## OPNsense

OPNsense's `filterlog` uses the same CSV format and should work the same way:
**System → Settings → Logging / targets**, UDP, application `filterlog`
(+ `suricata`). This hasn't been tested against a live OPNsense yet. Reports
welcome.
