#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace recon {

// On-screen list size. The SD log is bounded by the BssidSet capacity instead.
inline constexpr std::size_t MAX_WARDRIVE_NETWORKS = 500;

struct WardriveObservation {
  std::string ssid;
  std::string bssid;
  int32_t rssi = 0;
  uint8_t channel = 0;
  uint8_t encType = 0;
};

struct SeenNetwork {
  std::string ssid;
  std::string bssid;
  int32_t rssi = 0;
  uint8_t channel = 0;
  uint8_t encType = 0;
  uint32_t firstSeenMs = 0;
  uint32_t lastSeenMs = 0;
};

// "AA:BB:CC:DD:EE:FF" as a 48-bit integer, or 0 when malformed.
inline uint64_t bssidKey(const std::string& bssid) {
  if (bssid.size() != 17) return 0;
  uint64_t key = 0;
  for (std::size_t i = 0; i < 17; i++) {
    const char c = bssid[i];
    if (i % 3 == 2) {
      if (c != ':') return 0;
      continue;
    }
    uint8_t nibble;
    if (c >= '0' && c <= '9') {
      nibble = static_cast<uint8_t>(c - '0');
    } else if (c >= 'A' && c <= 'F') {
      nibble = static_cast<uint8_t>(c - 'A' + 10);
    } else if (c >= 'a' && c <= 'f') {
      nibble = static_cast<uint8_t>(c - 'a' + 10);
    } else {
      return 0;
    }
    key = (key << 4) | nibble;
  }
  return key;
}

// Every BSSID already written to the SD log, 8 bytes each in one open-addressing
// table. One allocation sized at start, so on PSRAM boards a large table lands in
// PSRAM and the log can run to tens of thousands of networks. Fills to 3/4.
class BssidSet {
 public:
  enum class Insert : uint8_t { Added, Present, Full };

  // slots must be a power of two. False when the table cannot be allocated.
  bool reserve(std::size_t slots) {
    table.reset(new (std::nothrow) uint64_t[slots]());
    capacity = table ? slots : 0;
    used = 0;
    return table != nullptr;
  }
  void clear() {
    if (table) std::fill(table.get(), table.get() + capacity, 0);
    used = 0;
  }
  void release() {
    table.reset();
    capacity = used = 0;
  }
  std::size_t size() const { return used; }
  std::size_t limit() const { return capacity / 4 * 3; }

  // key 0 is reserved for empty slots; bssidKey() never returns it for a real MAC
  // except 00:00:00:00:00:00, which is stored as 1 << 48.
  Insert insert(uint64_t key) {
    if (capacity == 0) return Insert::Full;
    if (key == 0) key = uint64_t{1} << 48;
    std::size_t slot = static_cast<std::size_t>((key * 0x9E3779B97F4A7C15ULL) >> 32) & (capacity - 1);
    while (table[slot] != 0) {
      if (table[slot] == key) return Insert::Present;
      slot = (slot + 1) & (capacity - 1);
    }
    if (used >= limit()) return Insert::Full;
    table[slot] = key;
    used++;
    return Insert::Added;
  }

 private:
  std::unique_ptr<uint64_t[]> table;
  std::size_t capacity = 0;
  std::size_t used = 0;
};

// Dedupes against `logged`, the full set of BSSIDs already in the SD log.
// newlyAdded receives first sightings for the log; `networks` (the on-screen
// list) keeps the first MAX_WARDRIVE_NETWORKS and tracks their latest signal.
// overflow is set when `logged` is full and a new BSSID could not be recorded.
// Returns the number added to the log.
inline std::size_t mergeWardriveScan(const std::vector<WardriveObservation>& observations, const uint32_t nowMs,
                                     BssidSet& logged, std::vector<SeenNetwork>& networks,
                                     std::vector<SeenNetwork>& newlyAdded, bool& overflow) {
  newlyAdded.clear();
  overflow = false;
  std::size_t added = 0;
  for (const WardriveObservation& observed : observations) {
    if (observed.bssid.empty()) continue;
    const uint64_t key = bssidKey(observed.bssid);
    const BssidSet::Insert result = logged.insert(key != 0 ? key : std::hash<std::string>{}(observed.bssid));
    if (result == BssidSet::Insert::Full) {
      overflow = true;
      continue;
    }
    if (result == BssidSet::Insert::Present) {
      const auto existing = std::find_if(networks.begin(), networks.end(),
                                         [&](const SeenNetwork& network) { return network.bssid == observed.bssid; });
      if (existing != networks.end()) {
        existing->rssi = observed.rssi;
        existing->lastSeenMs = nowMs;
      }
      continue;
    }

    SeenNetwork network{observed.ssid, observed.bssid, observed.rssi, observed.channel, observed.encType, nowMs, nowMs};
    if (networks.size() < MAX_WARDRIVE_NETWORKS) networks.push_back(network);
    newlyAdded.push_back(std::move(network));
    added++;
  }
  return added;
}

}  // namespace recon
