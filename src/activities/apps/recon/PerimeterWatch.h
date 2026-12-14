#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace recon {

inline constexpr std::size_t MAX_PERIMETER_BASELINE = 100;
inline constexpr std::size_t MAX_PERIMETER_INTRUSIONS = 50;

struct PerimeterObservation {
  std::string bssid;
  std::string ssid;
  int32_t rssi = 0;
  uint8_t channel = 0;
  uint8_t encType = 0;
};

struct PerimeterIntrusion {
  std::string bssid;
  std::string ssid;
  int32_t rssi = 0;
  uint8_t channel = 0;
  uint8_t encType = 0;
  uint32_t firstSeenMs = 0;
};

struct PerimeterBaseline {
  std::vector<std::string> bssids;
  bool overflow = false;
};

inline PerimeterBaseline capturePerimeterBaseline(const std::vector<PerimeterObservation>& observations) {
  PerimeterBaseline baseline;
  baseline.bssids.reserve(std::min(observations.size(), MAX_PERIMETER_BASELINE));
  for (const PerimeterObservation& observed : observations) {
    if (observed.bssid.empty()) continue;
    if (std::find(baseline.bssids.begin(), baseline.bssids.end(), observed.bssid) != baseline.bssids.end()) continue;
    if (baseline.bssids.size() >= MAX_PERIMETER_BASELINE) {
      baseline.overflow = true;
      continue;
    }
    baseline.bssids.push_back(observed.bssid);
  }
  return baseline;
}

// Returns true when at least one new BSSID could not fit in the report.
inline bool appendPerimeterIntrusions(const std::vector<PerimeterObservation>& observations,
                                      const std::vector<std::string>& baseline,
                                      std::vector<PerimeterIntrusion>& intrusions, const uint32_t nowMs) {
  bool overflow = intrusions.size() > MAX_PERIMETER_INTRUSIONS;
  if (overflow) intrusions.resize(MAX_PERIMETER_INTRUSIONS);
  for (const PerimeterObservation& observed : observations) {
    if (observed.bssid.empty()) continue;
    if (std::find(baseline.begin(), baseline.end(), observed.bssid) != baseline.end()) continue;
    const auto existing = std::find_if(intrusions.begin(), intrusions.end(),
                                       [&](const PerimeterIntrusion& entry) { return entry.bssid == observed.bssid; });
    if (existing != intrusions.end()) continue;
    if (intrusions.size() >= MAX_PERIMETER_INTRUSIONS) {
      overflow = true;
      continue;
    }
    intrusions.push_back({observed.bssid, observed.ssid, observed.rssi, observed.channel, observed.encType, nowMs});
  }
  return overflow;
}

}  // namespace recon
