#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace recon {

struct CrowdDeviceRecord {
  uint8_t mac[6];
  uint32_t lastSeenMs;
};

struct CrowdDensityEstimate {
  std::size_t probingDeviceCount;
  bool incomplete;
};

// Counts distinct probe MACs in a sliding window; this is not a people count.
inline CrowdDensityEstimate estimateCrowdDensity(const CrowdDeviceRecord* devices, const std::size_t count,
                                                 const uint32_t nowMs, const uint32_t windowMs,
                                                 const bool incomplete = false) {
  std::size_t probingDeviceCount = 0;
  for (std::size_t i = 0; i < count; i++) {
    if (static_cast<uint32_t>(nowMs - devices[i].lastSeenMs) >= windowMs) continue;

    bool alreadyCounted = false;
    for (std::size_t j = 0; j < i; j++) {
      if (static_cast<uint32_t>(nowMs - devices[j].lastSeenMs) < windowMs &&
          memcmp(devices[i].mac, devices[j].mac, sizeof(devices[i].mac)) == 0) {
        alreadyCounted = true;
        break;
      }
    }
    if (!alreadyCounted) probingDeviceCount++;
  }
  return {probingDeviceCount, incomplete};
}

}  // namespace recon
