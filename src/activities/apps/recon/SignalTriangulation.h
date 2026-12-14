#pragma once

#include <algorithm>
#include <cstdint>

// Pure analysis for the Signal Triangulation tile: averaging the RSSI samples of
// one reading and picking the strongest/weakest point. No radio or display deps,
// so it is unit-tested natively.
namespace recon::triangulation {

inline constexpr int kReadingCount = 3;
inline constexpr int kSamplesPerReading = 3;

// One averaged RSSI reading taken at a physical position.
struct Reading {
  int8_t rssi = 0;
  bool taken = false;
};

// Indices (into the readings array) of the strongest and weakest point.
struct Analysis {
  int strongest = 0;
  int weakest = 0;
};

// First occurrence wins on ties, so the diagram and "toward Point N" stay stable.
inline Analysis analyzeReadings(const Reading* readings, int count) {
  Analysis result;
  if (count <= 0) return result;
  const auto rssiLess = [](const Reading& a, const Reading& b) { return a.rssi < b.rssi; };
  result.strongest = static_cast<int>(std::max_element(readings, readings + count, rssiLess) - readings);
  result.weakest = static_cast<int>(std::min_element(readings, readings + count, rssiLess) - readings);
  return result;
}

// Mean of `samples` RSSI values summed into `accumulator`; 0 when no samples.
inline int8_t averageRssi(int32_t accumulator, int samples) {
  return samples > 0 ? static_cast<int8_t>(accumulator / samples) : 0;
}

}  // namespace recon::triangulation
