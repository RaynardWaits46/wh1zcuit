#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

// Pure BLE-tracker classification for the Tracker Detector: fingerprint a known
// tracker from its advertisement (manufacturer data + service UUIDs), and decide
// when a repeatedly-seen device looks like a follower. No BLE or display deps, so
// it is unit-tested natively.
namespace recon::trackers {

enum class TrackerType : uint8_t { None, AppleAirTag, AppleFindMy, SamsungSmartTag, Tile, GoogleFinder };

// Classify an advertiser. `mfData`/`mfLen` are the raw manufacturer-data bytes
// (company ID first, little-endian); `svcUuids` is the advertised service UUIDs
// concatenated as text. Returns None when it is not a recognizable tracker.
inline TrackerType identifyTracker(const uint8_t* mfData, size_t mfLen, const std::string& svcUuids) {
  if (mfData && mfLen >= 2) {
    const uint16_t companyId = static_cast<uint16_t>(mfData[0] | (mfData[1] << 8));
    if (companyId == 0x004C && mfLen >= 4) {  // Apple
      const uint8_t advType = mfData[2];
      if (advType == 0x12 && mfLen >= 5 && mfData[3] == 0x19) return TrackerType::AppleAirTag;
      if (advType == 0x12) return TrackerType::AppleFindMy;
    }
    if (companyId == 0x0075) return TrackerType::SamsungSmartTag;  // Samsung
  }
  if (svcUuids.find("feed") != std::string::npos || svcUuids.find("FEED") != std::string::npos)
    return TrackerType::Tile;
  if (svcUuids.find("fe2c") != std::string::npos || svcUuids.find("FE2C") != std::string::npos)
    return TrackerType::GoogleFinder;
  return TrackerType::None;
}

inline const char* trackerTypeName(TrackerType type) {
  switch (type) {
    case TrackerType::AppleAirTag:
      return "AirTag";
    case TrackerType::AppleFindMy:
      return "Find My";
    case TrackerType::SamsungSmartTag:
      return "SmartTag";
    case TrackerType::Tile:
      return "Tile";
    case TrackerType::GoogleFinder:
      return "Google";
    default:
      return "Unknown";
  }
}

// A tracker looks like a follower once it has been seen enough times across a
// long enough span, i.e. it stayed with you rather than being a one-off ping.
inline constexpr uint8_t kFollowThreshold = 3;
inline constexpr unsigned long kFollowTimeMs = 1800000;  // 30 minutes

inline bool isFollower(uint8_t seenCount, unsigned long firstSeen, unsigned long lastSeen) {
  return seenCount >= kFollowThreshold && (lastSeen - firstSeen) >= kFollowTimeMs;
}

}  // namespace recon::trackers
