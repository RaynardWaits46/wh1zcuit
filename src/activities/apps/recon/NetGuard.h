#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "HostScan.h"
#include "ReconCsv.h"

// Pure decision logic for the Network Guard tile. The activity runs the probes;
// everything here turns their raw outcomes into verdicts and log rows, so it can
// be unit tested on the host without a radio.
namespace recon::netguard {

// Skipped means the check could not run fairly (no internet, captive portal, no
// trusted clock). It never makes the overall verdict worse.
enum class Verdict : uint8_t { Pass, Warn, Fail, Skipped };

inline const char* verdictLabel(Verdict v) {
  switch (v) {
    case Verdict::Pass:
      return "PASS";
    case Verdict::Warn:
      return "WARN";
    case Verdict::Fail:
      return "FAIL";
    case Verdict::Skipped:
      return "SKIP";
  }
  return "?";
}

// Worst-wins: Fail beats Warn beats Pass; Skipped is ignored.
inline Verdict worst(Verdict a, Verdict b) {
  if (a == Verdict::Skipped) return b;
  if (b == Verdict::Skipped) return a;
  return static_cast<uint8_t>(a) > static_cast<uint8_t>(b) ? a : b;
}

// ---- captive portal ----

// Status code from an HTTP status line ("HTTP/1.1 204 No Content"), or -1.
inline int parseHttpStatus(const char* line) {
  if (line == nullptr || std::strncmp(line, "HTTP/", 5) != 0) return -1;
  const char* space = std::strchr(line, ' ');
  if (space == nullptr) return -1;
  int code = 0;
  int digits = 0;
  for (const char* p = space + 1; *p >= '0' && *p <= '9' && digits < 3; p++, digits++) code = code * 10 + (*p - '0');
  return digits == 3 ? code : -1;
}

// Google's probe answers 204 with no body. Anything else means a login page or
// a rewrite on the way (WARN: later checks may fail until you sign in).
// reached = false means the TCP connect itself failed: no internet path.
inline Verdict captiveFromGoogle(bool reached, int status) {
  if (!reached) return Verdict::Fail;
  return status == 204 ? Verdict::Pass : Verdict::Warn;
}

// Apple's fallback probe answers 200 with a page containing "Success".
inline Verdict captiveFromApple(bool reached, int status, bool bodyHasSuccess) {
  if (!reached) return Verdict::Fail;
  return status == 200 && bodyHasSuccess ? Verdict::Pass : Verdict::Warn;
}

// ---- DNS ----

// A random label under .invalid (RFC 6761) can never exist, so an honest
// resolver answers NXDOMAIN. Any address back means the resolver rewrites misses.
inline std::string invalidProbeName(uint32_t random) {
  char name[32];
  std::snprintf(name, sizeof(name), "ng-%08lx.invalid", static_cast<unsigned long>(random));
  return name;
}

inline Verdict nxdomainVerdict(bool resolved) { return resolved ? Verdict::Fail : Verdict::Pass; }

using Ip4 = std::array<uint8_t, 4>;

struct KnownName {
  const char* host;
  Ip4 a;
  Ip4 b;
};

// Public resolvers whose own hostnames resolve to fixed anycast addresses.
inline constexpr KnownName kKnownNames[] = {
    {"one.one.one.one", {1, 1, 1, 1}, {1, 0, 0, 1}},
    {"dns.google", {8, 8, 8, 8}, {8, 8, 4, 4}},
};
inline constexpr int kKnownNameCount = 2;

inline bool matchesKnown(const KnownName& name, const Ip4& got) { return got == name.a || got == name.b; }

// Per name: resolved to an expected address, resolved elsewhere, or no answer.
enum class Lookup : uint8_t { Match, Mismatch, NoAnswer };

// Any wrong answer is a spoof. No answers at all is suspicious but not proof.
inline Verdict knownNamesVerdict(const Lookup* results, int count) {
  int answered = 0;
  for (int i = 0; i < count; i++) {
    if (results[i] == Lookup::Mismatch) return Verdict::Fail;
    if (results[i] == Lookup::Match) answered++;
  }
  if (answered == count) return Verdict::Pass;
  return answered == 0 ? Verdict::Skipped : Verdict::Warn;
}

// ---- TLS interception ----

struct TlsProbe {
  bool tcpOk;  // port 443 accepted a plain TCP connect
  bool tlsOk;  // the handshake verified against the embedded roots
};

// Only hosts that answered on 443 count. Both failing verification is the
// signature of an intercepting proxy; one failing alone is more likely a quirk
// of that host, so it warns. A captive portal or an untrusted clock voids the test.
inline Verdict tlsVerdict(const TlsProbe* probes, int count, bool captive, bool clockTrusted) {
  if (captive || !clockTrusted) return Verdict::Skipped;
  int reachable = 0;
  int failed = 0;
  for (int i = 0; i < count; i++) {
    if (!probes[i].tcpOk) continue;
    reachable++;
    if (!probes[i].tlsOk) failed++;
  }
  if (reachable == 0) return Verdict::Skipped;
  if (failed == 0) return Verdict::Pass;
  return failed >= 2 && failed == reachable ? Verdict::Fail : Verdict::Warn;
}

// ---- client isolation and facts ----

// Other devices answering on the LAN means guests can reach each other.
inline Verdict isolationVerdict(int peersAnswered) { return peersAnswered > 0 ? Verdict::Warn : Verdict::Pass; }

enum class Security : uint8_t { Open, Wep, Wpa, Unknown };

inline Verdict securityVerdict(Security s) {
  switch (s) {
    case Security::Open:
      return Verdict::Warn;
    case Security::Wep:
      return Verdict::Fail;
    case Security::Wpa:
      return Verdict::Pass;
    case Security::Unknown:
      return Verdict::Skipped;
  }
  return Verdict::Skipped;
}

// ---- Tripwire ----

inline constexpr uint16_t kTripwirePorts[] = {22, 23, 80, 445, 3389};
inline constexpr int kTripwirePortCount = 5;

struct TripwireHit {
  uint32_t ip = 0;  // network order bytes packed a.b.c.d -> a<<24 | ...
  uint16_t port = 0;
  uint32_t count = 0;
  uint32_t lastSeenMs = 0;
  uint32_t lastLoggedMs = 0;
  uint32_t loggedCount = 0;  // count as of the last row written for this pair
};

inline uint32_t packIp(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
  return (static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(b) << 16) | (static_cast<uint32_t>(c) << 8) | d;
}

inline std::string ipString(uint32_t ip) {
  return hostscan::ipToString(ip >> 24, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
}

// Fixed-size table of (source, port) pairs. A scanner hammering one port stays
// one row; when the table is full the stalest row makes room. record() says
// whether this hit should be written to the log: the first hit always, then at
// most once per interval so a flood cannot fill the card.
template <int Capacity>
class TripwireTable {
 public:
  static constexpr uint32_t kLogIntervalMs = 10000;

  bool record(uint32_t ip, uint16_t port, uint32_t nowMs) {
    TripwireHit* hit = find(ip, port);
    if (hit == nullptr) {
      hit = slotForNew();
      *hit = TripwireHit{};
      hit->ip = ip;
      hit->port = port;
    }
    const bool first = hit->count == 0;
    hit->count++;
    total++;
    hit->lastSeenMs = nowMs;
    if (first || nowMs - hit->lastLoggedMs >= kLogIntervalMs) {
      hit->lastLoggedMs = nowMs;
      hit->loggedCount = hit->count;
      return true;
    }
    return false;
  }

  // Hands each row whose count moved since it was last written to fn, then marks
  // it written. Used when Tripwire stops, so the log ends with the real totals
  // that the rate limit held back.
  template <typename Fn>
  void takeUnlogged(Fn&& fn) {
    for (int i = 0; i < used; i++) {
      if (hits[i].count == hits[i].loggedCount) continue;
      hits[i].loggedCount = hits[i].count;
      fn(hits[i]);
    }
  }

  int size() const { return used; }
  uint32_t totalHits() const { return total; }
  const TripwireHit& at(int i) const { return hits[i]; }
  const TripwireHit* lookup(uint32_t ip, uint16_t port) const {
    for (int i = 0; i < used; i++) {
      if (hits[i].ip == ip && hits[i].port == port) return &hits[i];
    }
    return nullptr;
  }

 private:
  TripwireHit hits[Capacity];
  int used = 0;
  uint32_t total = 0;

  TripwireHit* find(uint32_t ip, uint16_t port) {
    for (int i = 0; i < used; i++) {
      if (hits[i].ip == ip && hits[i].port == port) return &hits[i];
    }
    return nullptr;
  }

  TripwireHit* slotForNew() {
    if (used < Capacity) return &hits[used++];
    int stalest = 0;
    for (int i = 1; i < used; i++) {
      if (hits[i].lastSeenMs < hits[stalest].lastSeenMs) stalest = i;
    }
    return &hits[stalest];
  }
};

inline constexpr const char* kTripwireCsvHeader = "time,src_ip,dst_port,count\n";

inline std::string tripwireCsvRow(const std::string& time, const TripwireHit& hit) {
  return csvField(time) + "," + ipString(hit.ip) + "," + std::to_string(hit.port) + "," + std::to_string(hit.count) +
         "\n";
}

}  // namespace recon::netguard
