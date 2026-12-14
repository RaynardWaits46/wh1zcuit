#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace recon {

constexpr std::size_t MAX_NETWORK_CHANGE_APS = 200;

struct NetworkRecord {
  std::string bssid;
  std::string ssid;
  uint8_t channel = 0;
  uint8_t encType = 0;
};

struct NetworkChangeEntry {
  enum class Kind { New, Gone, Changed };

  Kind kind = Kind::New;
  NetworkRecord before;
  NetworkRecord current;
  bool ssidChanged = false;
  bool channelChanged = false;
  bool encChanged = false;
  bool encDowngraded = false;
};

struct NetworkDiff {
  std::vector<NetworkChangeEntry> entries;
  std::size_t newCount = 0;
  std::size_t goneCount = 0;
  std::size_t changedCount = 0;
};

inline bool parseByte(const std::string& text, unsigned& value);
inline int encryptionStrength(uint8_t type);

// A length-prefixed format preserves arbitrary SSID bytes, including separators.
inline std::string serializeNetworkRecords(const std::vector<NetworkRecord>& records) {
  std::string serialized = "NCH1:" + std::to_string(records.size()) + "\n";
  for (const NetworkRecord& record : records) {
    const std::string channel = std::to_string(record.channel);
    const std::string encType = std::to_string(record.encType);
    const std::string* fields[] = {&record.bssid, &record.ssid, &channel, &encType};
    for (const std::string* field : fields) {
      serialized += std::to_string(field->size());
      serialized += ':';
      serialized += *field;
    }
    serialized += '\n';
  }
  return serialized;
}

inline bool parseNetworkRecords(const std::string& serialized, std::vector<NetworkRecord>& records) {
  records.clear();
  const std::size_t headerEnd = serialized.find('\n');
  if (headerEnd == std::string::npos || serialized.compare(0, 5, "NCH1:") != 0) return false;
  const std::string countText = serialized.substr(5, headerEnd - 5);
  if (countText.empty()) return false;
  std::size_t count = 0;
  for (char c : countText) {
    if (c < '0' || c > '9') return false;
    if (count > MAX_NETWORK_CHANGE_APS / 10) return false;
    count = count * 10 + static_cast<std::size_t>(c - '0');
    if (count > MAX_NETWORK_CHANGE_APS) return false;
  }

  std::vector<NetworkRecord> parsed;
  parsed.reserve(count);
  std::size_t pos = headerEnd + 1;
  for (std::size_t i = 0; i < count; ++i) {
    std::string fields[4];
    for (std::string& field : fields) {
      const std::size_t colon = serialized.find(':', pos);
      if (colon == std::string::npos || colon == pos) return false;
      std::size_t length = 0;
      for (std::size_t j = pos; j < colon; ++j) {
        const char c = serialized[j];
        if (c < '0' || c > '9') return false;
        if (length > (serialized.size() - static_cast<std::size_t>(c - '0')) / 10) return false;
        length = length * 10 + static_cast<std::size_t>(c - '0');
      }
      pos = colon + 1;
      if (length > serialized.size() - pos) return false;
      field.assign(serialized.data() + pos, length);
      pos += length;
    }
    if (pos >= serialized.size() || serialized[pos++] != '\n') return false;

    unsigned channel = 0;
    unsigned encType = 0;
    if (!parseByte(fields[2], channel) || !parseByte(fields[3], encType)) return false;
    parsed.push_back(NetworkRecord{std::move(fields[0]), std::move(fields[1]), static_cast<uint8_t>(channel),
                                   static_cast<uint8_t>(encType)});
  }
  if (pos != serialized.size()) return false;
  records.swap(parsed);
  return true;
}

inline NetworkDiff diffAgainstBaseline(const std::vector<NetworkRecord>& baseline,
                                       const std::vector<NetworkRecord>& current) {
  NetworkDiff diff;
  for (const NetworkRecord& now : current) {
    const auto prior = std::find_if(baseline.begin(), baseline.end(),
                                    [&](const NetworkRecord& entry) { return entry.bssid == now.bssid; });
    if (prior == baseline.end()) {
      diff.entries.push_back(NetworkChangeEntry{NetworkChangeEntry::Kind::New, {}, now});
      ++diff.newCount;
      continue;
    }
    NetworkChangeEntry change;
    change.kind = NetworkChangeEntry::Kind::Changed;
    change.before = *prior;
    change.current = now;
    change.ssidChanged = prior->ssid != now.ssid;
    change.channelChanged = prior->channel != now.channel;
    change.encChanged = prior->encType != now.encType;
    change.encDowngraded = change.encChanged && encryptionStrength(now.encType) >= 0 &&
                           encryptionStrength(prior->encType) > encryptionStrength(now.encType);
    if (change.ssidChanged || change.channelChanged || change.encChanged) {
      diff.entries.push_back(std::move(change));
      ++diff.changedCount;
    }
  }
  for (const NetworkRecord& before : baseline) {
    const auto now = std::find_if(current.begin(), current.end(),
                                  [&](const NetworkRecord& entry) { return entry.bssid == before.bssid; });
    if (now == current.end()) {
      diff.entries.push_back(NetworkChangeEntry{NetworkChangeEntry::Kind::Gone, before, {}});
      ++diff.goneCount;
    }
  }
  return diff;
}

inline bool parseByte(const std::string& text, unsigned& value) {
  if (text.empty()) return false;
  value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') return false;
    value = value * 10 + static_cast<unsigned>(c - '0');
    if (value > 255) return false;
  }
  return true;
}

inline int encryptionStrength(uint8_t type) {
  switch (type) {
    case 0:  // Open
      return 0;
    case 1:  // WEP
      return 1;
    case 2:  // WPA-PSK
      return 2;
    case 3:  // WPA2-PSK
    case 4:  // WPA/WPA2-PSK
      return 3;
    case 6:  // WPA3-PSK
    case 7:  // WPA2/WPA3-PSK
      return 4;
    default:
      return -1;
  }
}

}  // namespace recon
