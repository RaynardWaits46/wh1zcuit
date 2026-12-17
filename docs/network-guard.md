# Network Guard: design scope

**BLUF:** One new DEFENSE tile with two modes. **Check** joins a network and answers "is this network lying to me?" with a short pass/warn/fail report: captive portal, DNS rewriting, TLS interception, and whether other clients are visible. **Tripwire** turns the reader into a tiny honeypot on the network it joined: it accepts connections on a few common ports, logs who knocked, and closes. Everything it needs (Wi-Fi, lwIP, wolfSSL) is already in the build, so the cost is our own code, likely a few tens of KB. Build it on `feat/network-guard`, branched from `wh1zcuit-main`.

## Goals and non-goals

Goals:
- Give a clear, glanceable verdict about an unfamiliar network (hotel, cafe, conference).
- Detect internal scanning on networks Ian manages (home LAN, homelab).
- Stay within the Wh1zcuit scope: defense only, no attack capability.

Non-goals (out of scope for v1):
- No fake services. Tripwire never reads or stores what a visitor sends (no credentials, no payloads).
- No rogue-DHCP detection. lwIP's DHCP client already owns UDP 68, so a second listener would fight it. Revisit later if needed.
- No shipping logs to a SIEM. The CSV format is chosen so that can be added later.
- No certificate pinning of individual sites. CA-chain verification against a small embedded root set covers the interception case (see below).

## Constraints

- **Flash.** The release app is 5,681,952 bytes of the 6,553,600-byte app slot, about 851 KiB free. Measure the `x4c-gh_release` app size before and after; budget target under 60 KB for this tile.
- **Radio.** Station mode only. The tile owns the link it raises and drops it on exit, like Host Scanner and DNS Lookup (`WifiSelectionActivity`, then `WiFi.disconnect(false)` in `onExit`).
- **TLS.** Every HTTPS fetch in the firmware today calls `setInsecure()` (the wolfSSL transport has no CA bundle wired). Network Guard must not: its TLS check calls `setCACert()` with an embedded root set. See "Related finding".
- **Heap.** Check `HttpDownloader::MIN_TLS_FREE_HEAP` / `MIN_TLS_MAX_ALLOC` before any TLS connect, and fail into the report as "skipped: low memory" instead of attempting it.
- **E-ink and buttons.** No live feeds. Redraw only when a check finishes or a new Tripwire hit arrives, rate-limited.
- **Power.** Tripwire keeps the reader awake while armed (`preventAutoSleep()` returns true, as Packet Monitor does). Show that on screen.

## Mode 1: Check this network

Runs after `WifiSelectionActivity` returns connected. Each check produces PASS, WARN, FAIL, or SKIPPED with a one-line reason.

| # | Check | How | Result |
|---|---|---|---|
| 1 | Captive portal | Plain HTTP GET `http://connectivitycheck.gstatic.com/generate_204` (fallback `http://captive.apple.com/hotspot-detect.html`). Expect 204 / exact "Success" body. | 204: PASS. Redirect or other body: WARN "captive portal" (later checks may fail until you sign in). No answer: FAIL "no internet". |
| 2 | DNS rewriting (NXDOMAIN) | `WiFi.hostByName()` on a random label under `.invalid` (RFC 6761 guarantees it never resolves). | No address: PASS. Any address: FAIL "DNS rewrites unknown names". |
| 3 | DNS answers for fixed names | Resolve `one.one.one.one` and `dns.google` through the network's DNS. Expected sets: `1.1.1.1`/`1.0.0.1` and `8.8.8.8`/`8.8.4.4`. | All in the expected set: PASS. Otherwise FAIL "DNS answers altered". |
| 4 | TLS interception | HTTPS GET to two known hosts (for example `https://www.google.com/generate_204` and `https://one.one.one.one/`) with `setCACert()` set to the matching embedded roots, after checks 1 to 3. | Handshake verifies: PASS. Verification fails while plain TCP to the host works: FAIL "TLS intercepted". Captive portal active: SKIPPED. |
| 5 | Client isolation | Sweep the local /24 with Host Scanner's logic, capped at a short time budget, counting hosts other than the gateway and the reader. | Zero peers: PASS "isolated (others can't reach you)". Peers found: WARN "N other devices visible; they can reach you too". Home network: informational, not a failure. |
| 6 | Network facts | Show SSID, security mode (open / WPA2 / WPA3), gateway IP, DNS server IP, reader IP. | Open network: WARN. |

Report screen: one line per check, then an overall verdict (worst result wins). Confirm reruns; Back exits; "Save" writes the report to `/recon/netcheck_<time>.txt`.

Embedded roots: ship only the roots the test hosts chain to (expected: GTS Root R1/R4 or GlobalSign for Google, and the root used by Cloudflare's `one.one.one.one`). **Confirm the actual chains on hardware before picking**; roots are long-lived, but the picks must match what the hosts serve today. A few KB of PEM.

## Mode 2: Tripwire

Arms listeners on TCP 22, 23, 80, 445, 3389 (SSH, Telnet, HTTP, SMB, RDP: the ports an internal scan hits first).

- Non-blocking lwIP sockets with `select()`, polled from the activity loop. On accept: record time, source IP and port, destination port; look up the source MAC in lwIP's ARP table when the source is on-link; close immediately. Never `recv()`.
- Per-source aggregation: count, first and last seen, ports touched. Cap the in-memory table (for example 32 sources) with oldest-evicted.
- Rate-limit per source so a full port scan becomes one log line per port, not thousands.
- Append each new event to `/recon/tripwire_<time>.csv` through `recon::csvField` (columns: time, src_ip, src_mac, dst_port, count). Stop recording on the first failed SD write, as Packet Monitor does.
- Screen: armed state, reader IP, ports, total hits, last source and port, "keeping the reader awake". Back disarms and exits.
- If a port fails to bind (already in use), show it as skipped and keep the others.

Expected behavior to document for users: on guest networks with client isolation, Tripwire sees nothing because no one can reach it. That pairs with check 5.

## Pure logic to unit-test (`NetGuard.h`, `test/net_guard/`)

- Verdict rules: map raw observations (HTTP status and body, resolved addresses, TLS result, peer count, security mode) to PASS/WARN/FAIL/SKIPPED with reasons, and the overall verdict (worst wins; captive portal turns check 4 into SKIPPED).
- Expected-address matching for check 3.
- Random `.invalid` label generation (format only; randomness from the existing RNG).
- Tripwire aggregation table: insert, update, eviction, rate limit.
- CSV row formatting through `recon::csvField`.

## UI and registration

- DEFENSE category in `AppsMenuActivity`, title "Network Guard", description "Is this network safe?". Add the i18n keys to `english.yaml`; `tr()` takes literal keys only.
- First screen: two rows, "Check this network" and "Tripwire". Side keys scroll (`wasReleased(Button::Up/Down)`, swap-aware); bottom keys stay Back / Confirm / Left / Right.
- Reuse `WifiSelectionActivity` for joining. If already connected, skip it.

## Definition of done (from the working contract)

- Every GUI, renderer, HAL, and Wi-Fi call copied from a working tile or checked against the headers.
- clang-format clean (new files included); cppcheck clean on `x4c` and `x4c-gh_release`; host tests pass with the new `net_guard` tests.
- Symbol check: no new dependency pulls in removed code; record the app-size delta.
- Hardware tests (below) pass on a dev build, then on a release candidate through Part 0.

## Hardware test plan

1. Home network: Check shows PASS for 1 to 4, WARN with a peer count for 5.
2. A captive-portal network (or a phone hotspot with a test portal): check 1 WARN, check 4 SKIPPED.
3. DNS rewriting: point the test network's DHCP DNS at a resolver that answers everything (for example a Pi-hole wildcard rule) and confirm checks 2 and 3 FAIL.
4. TLS interception: run mitmproxy on the homelab as the gateway for a test SSID and confirm check 4 FAILs.
5. Tripwire on the home LAN: scan the reader from a laptop with `nmap -Pn -p 22,23,80,445,3389 <reader-ip>`; expect one aggregated source with five ports, a CSV on the card, and no crash after repeated scans.
6. Guest network with isolation: Tripwire stays at zero hits; check 5 reports isolated.
7. Exit from every state drops Wi-Fi and frees the sockets (re-enter twice, no "port in use").

## Related finding (separate from this tile)

All existing HTTPS clients (HTTP Client tile, OPDS, KOReader sync, the web server's outbound fetch) call `setInsecure()`, so they accept any certificate. `HttpDownloader.h`'s comment says HTTPS "is verified against the CA bundle", which isn't true today. Track separately: fix the comment, and decide whether to wire a CA set for the user-facing HTTP Client tile. Network Guard's embedded roots are a first step.
