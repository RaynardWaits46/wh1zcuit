#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace recon {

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

// Returns the number added; newlyAdded receives those records for durable logging.
inline std::size_t mergeWardriveScan(const std::vector<WardriveObservation>& observations, const uint32_t nowMs,
                                     std::vector<SeenNetwork>& networks, std::vector<SeenNetwork>& newlyAdded,
                                     bool& overflow) {
  newlyAdded.clear();
  overflow = networks.size() > MAX_WARDRIVE_NETWORKS;
  if (overflow) networks.resize(MAX_WARDRIVE_NETWORKS);

  std::size_t added = 0;
  for (const WardriveObservation& observed : observations) {
    if (observed.bssid.empty()) continue;
    const auto existing = std::find_if(networks.begin(), networks.end(),
                                       [&](const SeenNetwork& network) { return network.bssid == observed.bssid; });
    if (existing != networks.end()) {
      existing->rssi = observed.rssi;
      existing->lastSeenMs = nowMs;
      continue;
    }
    if (networks.size() >= MAX_WARDRIVE_NETWORKS) {
      overflow = true;
      continue;
    }

    SeenNetwork network{observed.ssid, observed.bssid, observed.rssi, observed.channel, observed.encType, nowMs, nowMs};
    networks.push_back(network);
    newlyAdded.push_back(std::move(network));
    added++;
  }
  return added;
}

}  // namespace recon
