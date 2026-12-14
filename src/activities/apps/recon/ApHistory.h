#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace recon {

inline constexpr std::size_t MAX_AP_HISTORY_ENTRIES = 200;

struct ApObservation {
  std::string ssid;
  std::string bssid;
  uint8_t channel;
  uint8_t encType;
  int32_t rssi;
};

struct ApHistoryEntry {
  std::string ssid;
  std::string bssid;
  uint8_t channel;
  uint8_t encType;
  int32_t rssiNow;
  int32_t rssiBest;
  uint32_t firstSeenMs;
  uint32_t lastSeenMs;
  uint32_t timesSeen;
  bool ssidChanged;
  bool channelChanged;
};

// Returns true when every observation fit in the bounded session history.
inline bool mergeApHistory(const std::vector<ApObservation>& observations, const uint32_t nowMs,
                           std::vector<ApHistoryEntry>& history) {
  bool overflowed = false;
  for (const ApObservation& observed : observations) {
    auto entry = history.begin();
    while (entry != history.end() && entry->bssid != observed.bssid) ++entry;

    if (entry == history.end()) {
      if (history.size() >= MAX_AP_HISTORY_ENTRIES) {
        overflowed = true;
        continue;
      }
      history.push_back({observed.ssid, observed.bssid, observed.channel, observed.encType, observed.rssi,
                         observed.rssi, nowMs, nowMs, 1, false, false});
      continue;
    }

    if (entry->ssid != observed.ssid) entry->ssidChanged = true;
    if (entry->channel != observed.channel) entry->channelChanged = true;
    if (entry->lastSeenMs != nowMs) entry->timesSeen++;
    entry->ssid = observed.ssid;
    entry->channel = observed.channel;
    entry->encType = observed.encType;
    entry->rssiNow = observed.rssi;
    if (observed.rssi > entry->rssiBest) entry->rssiBest = observed.rssi;
    entry->lastSeenMs = nowMs;
  }
  return !overflowed;
}

}  // namespace recon
