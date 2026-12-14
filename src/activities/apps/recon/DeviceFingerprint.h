#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

// Pure probe-request fingerprinting for the device-fingerprint tile. Walks the
// tagged elements after the 24-byte management header and derives a signature
// over element order and capability fields, plus a coarse device guess with an
// explicit confidence. The signature is usually stable per device model, so it
// can link one device's randomized MACs, but scan types can differ and devices
// of one model share it. No radio/display deps, so it is unit-tested natively.
namespace recon {

enum class Confidence : uint8_t { Low, Medium, High };

struct Fingerprint {
  uint8_t srcMac[6];   // Address 2
  bool randomizedMac;  // locally administered bit
  // Static strings
  const char* guess;
  const char* basis;
  Confidence confidence;
  uint32_t signature;
  bool ht;
  bool vht;
  bool he;
};

inline const char* confidenceLabel(const Confidence c) {
  switch (c) {
    case Confidence::High:
      return "high";
    case Confidence::Medium:
      return "medium";
    case Confidence::Low:
      break;
  }
  return "low";
}

namespace detail {
constexpr uint32_t kFnvOffset = 2166136261u;
constexpr uint32_t kFnvPrime = 16777619u;

inline uint32_t fnv(uint32_t hash, const uint8_t byte) { return (hash ^ byte) * kFnvPrime; }

inline uint32_t fnv(uint32_t hash, const uint8_t* bytes, const uint8_t n) {
  for (uint8_t i = 0; i < n; i++) hash = fnv(hash, bytes[i]);
  return hash;
}

inline void setGuess(Fingerprint& out, const char* guess, const char* basis, const Confidence confidence) {
  out.guess = guess;
  out.basis = basis;
  out.confidence = confidence;
}

inline bool ouiIs(const uint8_t* body, const uint8_t a, const uint8_t b, const uint8_t c) {
  return body[0] == a && body[1] == b && body[2] == c;
}
}  // namespace detail

// True when `frame` is a probe request, filling `out`. `len` must exclude the
// FCS, or its four bytes can parse as a spurious trailing element. The walk
// stops at the first element that overruns `len`.
inline bool fingerprintProbeRequest(const uint8_t* frame, const uint16_t len, Fingerprint& out) {
  if (len < 24) return false;
  if ((frame[0] & 0xFC) != 0x40) return false;

  // Element IDs (802.11-2020 9.4.2)
  constexpr uint8_t kSsid = 0;
  constexpr uint8_t kRates = 1;
  constexpr uint8_t kHtCaps = 45;
  constexpr uint8_t kExtRates = 50;
  constexpr uint8_t kVhtCaps = 191;
  constexpr uint8_t kExtension = 255;
  constexpr uint8_t kHeCapsExtId = 35;
  constexpr uint8_t kVendor = 221;

  uint32_t hash = detail::kFnvOffset;
  bool apple = false;
  bool samsung = false;
  bool p2p = false;
  out.ht = false;
  out.vht = false;
  out.he = false;
  memcpy(out.srcMac, frame + 10, 6);
  out.randomizedMac = (out.srcMac[0] & 0x02) != 0;

  // SSID and channel contents (and SSID length) vary per probe, so they stay out
  // of the hash.
  // The Order bit (+HTC) adds a 4-byte HT Control field after the header.
  uint32_t pos = (frame[1] & 0x80) ? 28 : 24;
  while (pos + 2 <= len) {
    const uint8_t id = frame[pos];
    const uint8_t elemLen = frame[pos + 1];
    if (pos + 2 + elemLen > len) break;
    const uint8_t* body = frame + pos + 2;
    hash = detail::fnv(hash, id);
    if (id != kSsid) hash = detail::fnv(hash, elemLen);

    switch (id) {
      case kRates:
      case kExtRates:
        hash = detail::fnv(hash, body, elemLen);
        break;
      case kHtCaps:
        out.ht = true;
        if (elemLen >= 2) {
          // HT Capability Information, minus the SM Power Save bits (2-3): some
          // drivers change them at runtime, which would split one device.
          hash = detail::fnv(hash, static_cast<uint8_t>(body[0] & ~0x0C));
          hash = detail::fnv(hash, body[1]);
        }
        break;
      case kVhtCaps:
        out.vht = true;
        if (elemLen >= 4) hash = detail::fnv(hash, body, 4);  // VHT Capabilities Information
        break;
      case kExtension:
        if (elemLen >= 1) {
          hash = detail::fnv(hash, body[0]);
          if (body[0] == kHeCapsExtId) out.he = true;
        }
        break;
      case kVendor:
        if (elemLen >= 4) {
          hash = detail::fnv(hash, body, 4);  // OUI + vendor type
          if (detail::ouiIs(body, 0x00, 0x17, 0xF2)) apple = true;
          if (detail::ouiIs(body, 0x00, 0x00, 0xF0)) samsung = true;
          if (detail::ouiIs(body, 0x50, 0x6F, 0x9A) && body[3] == 0x09) p2p = true;  // Wi-Fi Alliance P2P
        }
        break;
      default:
        break;
    }
    pos += 2 + elemLen;
  }
  out.signature = hash;

  // Strongest signal wins. Only the Apple element is a well-documented vendor
  // marker in probes; the rest narrow the device class, so they stay low.
  if (apple) {
    detail::setGuess(out, "Apple", "Apple vendor element", Confidence::High);
  } else if (samsung) {
    detail::setGuess(out, "Samsung", "Samsung vendor element", Confidence::Low);
  } else if (p2p) {
    detail::setGuess(out, "Wi-Fi Direct device", "Wi-Fi Direct element", Confidence::Low);
  } else if (!out.ht) {
    detail::setGuess(out, "Legacy (no 802.11n)", "No HT capability", Confidence::Low);
  } else if (out.randomizedMac) {
    detail::setGuess(out, "Unknown (randomized MAC)", "Randomized MAC only", Confidence::Low);
  } else {
    detail::setGuess(out, "Unknown", "No distinguishing signal", Confidence::Low);
  }
  return true;
}

struct DeviceRecord {
  Fingerprint fp;
  int rssi;
  uint32_t count;
  unsigned long lastSeen;
};

// Merge one sighting into `devices`, keyed by MAC. A device's probes differ
// (wildcard vs directed), so each MAC keeps its strongest fingerprint, and the
// first at equal strength so its signature does not flip between variants.
inline void recordSighting(std::vector<DeviceRecord>& devices, const size_t maxDevices, const Fingerprint& fp,
                           const int rssi, const unsigned long now) {
  const auto it = std::find_if(devices.begin(), devices.end(),
                               [&fp](const DeviceRecord& d) { return memcmp(d.fp.srcMac, fp.srcMac, 6) == 0; });
  if (it != devices.end()) {
    if (fp.confidence > it->fp.confidence) it->fp = fp;
    it->rssi = rssi;
    it->count++;
    it->lastSeen = now;
    return;
  }
  DeviceRecord d;
  d.fp = fp;
  d.rssi = rssi;
  d.count = 1;
  d.lastSeen = now;
  if (devices.size() < maxDevices) {
    devices.push_back(d);
    return;
  }
  // Full: rotating randomized MACs would otherwise lock out new devices, so
  // replace the one seen longest ago.
  if (devices.empty()) return;
  *std::min_element(devices.begin(), devices.end(),
                    [](const DeviceRecord& a, const DeviceRecord& b) { return a.lastSeen < b.lastSeen; }) = d;
}

}  // namespace recon
