# 🛡️ Bad IPs - Distributed IP Blocking System

[![Version](https://img.shields.io/badge/version-4.3.3-blue.svg)](https://github.com/permittivity2/bad-ips/releases)
[![Status](https://img.shields.io/badge/status-ALPHA-red.svg)](https://github.com/permittivity2/bad-ips)
[![License](https://img.shields.io/badge/license-Proprietary-red.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu-orange.svg)](https://projects.silverliningsllc.com/bad-ips/)

# BadIPs

BadIPs is a distributed, log-driven IP blocking daemon for Linux systems built around nftables, Perl, and an optional central PostgreSQL database.

It monitors logs from systemd journald units and/or plain log files, detects suspicious activity using configurable patterns, blocks offending IPs locally using nftables sets with timeouts, and can optionally share those blocks across an entire server fleet.

This is **not Fail2ban**.  
BadIPs is a coordinated, deterministic, network-wide ban system intended for environments with multiple servers and a desire for shared intelligence and predictable behavior.

Website for install and full documentation:  https://projects.silverliningsllc.com/bad-ips/

---

## Role Mode (4.0): one edge, many reporters

For a fleet where every internet connection enters through one edge, set a
**role** and the 4.0 engine runs instead of the 3.x daemon:

- `role = report` — watch logs, report attackers to the shared ban list; never
  touches the local firewall (behind a proxy, blocking there would do nothing).
- `role = block` — the edge: reads the whole shared list plus public feeds
  (Spamhaus DROP) and drops them, on `block_interfaces` only.
- `role = off` — installed, switched off.

What changed for safety: every rule counts repeats within a window measured
by the log line's own time; the client address is pinned to a fixed place in
the line (an attacker cannot get an innocent server banned by typing its
address into a username); never-block networks are refused in code (IPv4 and
IPv6, overlaps in either direction) *and* survive nftables reloads; bans
survive reloads too; DNS is never blocked; and `bad_ips unban <addr>` lifts a
ban everywhere within a minute (`bad_ips why <addr>` says why it happened).
Rules live in `badips.d/60-rules.conf`; check them against a real log with
`bad_ips test-rules <logfile>`. See `man bad_ips` (ROLE MODE) for every key.

Without a role, nothing changes: the 3.x daemon runs exactly as before.

## Why BadIPs Exists

Fail2ban works well on a single host, but it becomes harder to reason about at scale. It does not natively share bans across machines, provides limited long-term visibility into why an IP was banned, and can be awkward to reload or extend cleanly in more complex environments.

BadIPs was designed to address these issues by clearly separating detection, blocking, and synchronization. It allows bans to be shared across hosts when desired, uses nftables sets with timeouts for efficient blocking, and emphasizes explicit control, clarity, and debuggability.

---

## High-Level Architecture

BadIPs runs as a single supervisor process that manages multiple worker threads. All communication happens via thread-safe queues.

Logs (journald units and files)  
→ Pattern matching and detection  
→ IP extraction  
→ ips_to_block_queue  
→ nft_blocker thread → nftables sets (with TTL)  
→ sync_to_central_db_queue  
→ central_db_sync thread → PostgreSQL  
← pull_global_blocks thread ← PostgreSQL  

No worker directly calls another worker. Shutdowns and reloads are coordinated via shared flags.

---

## Core Features

### Log-Driven Blocking

- Reads from systemd journald units and plain log files
- Supports IPv4 and IPv6
- Uses configurable regular expression patterns
- Extracts all IPs from matching log lines

### nftables-Native

- Uses nftables sets with timeouts
- No rule churn
- Fast lookups
- Clean expiration handling

### Distributed Intelligence (Optional)

- Blocks detected on one host can be shared with all hosts
- Uses PostgreSQL as a coordination backend
- Prevents re-learning the same attackers everywhere
- **Flexible deployment modes:**
  - Honeypot mode: Detects and blocks locally without reporting
  - Push-only: Reports data without consuming others' blocks
  - Pull-only: Leverages collective intelligence without reporting
  - Full sync: Bidirectional sharing across the entire fleet

### Public Blocklist Plugins

- Plugin framework for external blocklists
- Each plugin runs in its own thread
- Plugins enqueue IPs using the same mechanism as detectors
- External data ingestion is isolated from core logic

### Safe Reloads

- SIGHUP triggers:
  - worker shutdown
  - configuration reload
  - nftables static set refresh
  - worker restart
- No process restart required
- Designed to avoid partial or inconsistent state

### Graceful Shutdown

- Queues are drained
- Workers are joined cleanly
- Timeouts are enforced
- Remaining work is logged explicitly

---

## What This Is Not

- Not a GUI tool
- Not a firewall frontend
- Not an IDS or IPS replacement
- Not heuristic or machine-learning based
- Not “magic”

BadIPs is intentionally deterministic.

---

## Firewall Compatibility

BadIPs is compatible with all major Linux firewalls and works alongside them with no conflicts:

- **UFW (Uncomplicated Firewall)** ✅ Fully compatible - both work independently
- **firewalld** ✅ Compatible - uses separate nftables table
- **Custom nftables rules** ✅ Compatible - uses isolated `table inet badips`
- **iptables** ⚠️ Legacy - use nftables instead (iptables-nft compatibility layer supported)

BadIPs operates at the **prerouting hook** with **priority -150**, which runs before most firewall rules. This means:
- Malicious IPs are dropped before they reach your main firewall
- Processing overhead is reduced
- Both systems operate independently with no configuration conflicts
- No changes to your firewall rules are needed

---

## Installation Overview

BadIPs is currently alpha software and intended for controlled environments.

A typical installation involves installing Perl dependencies, creating the required nftables sets, optionally provisioning a PostgreSQL database, configuring `badips.conf` and detector configuration files, and starting the daemon. Packaging as a `.deb` is recommended for real deployments.

---

## Configuration Overview

The main configuration file defines nftables details, database connectivity, timing parameters, and global defaults.

Detector configuration files define log sources and matching patterns. Detectors may contribute journald units, file sources, and regular expression patterns. All detector inputs are merged at runtime.

---

## Public Blocklist Plugins

BadIPs supports public blocklist plugins. Each plugin runs in its own thread, fetches and processes its own data, and enqueues IPs for blocking using the same mechanism as log-based detectors. Plugins respect reload and shutdown signals.

---

## Signals

| Signal   | Behavior |
|----------|----------|
| SIGTERM  | Graceful shutdown |
| SIGINT   | Graceful shutdown |
| SIGQUIT  | Graceful shutdown |
| SIGHUP   | Reload configuration and restart workers |

---

## Logging

BadIPs uses Log::Log4perl for logging. Thread names are injected into the logging context. Log configuration changes can be detected and trigger worker reloads.

---

## Status

BadIPs is alpha software. It is used in real environments by the author but is still evolving. Expect configuration changes, additional documentation, and new plugins over time.

---

## Philosophy

Make it obvious.  
Make it boring.  
Make it correct.

BadIPs favors clarity over cleverness, explicit control over heuristics, and debuggability over magic.

