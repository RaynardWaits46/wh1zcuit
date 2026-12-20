#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>

namespace wardrive_go {
constexpr size_t FRAME_HEADER_SIZE = 12;
constexpr size_t MAX_FRAME_SIZE = 200;
constexpr uint8_t FRAME_COMMAND = 1;
constexpr uint8_t FRAME_ACK = 2;
constexpr uint8_t FRAME_DATA = 3;

struct CommandView {
  uint32_t id;
  std::string_view text;
  bool framed;
};

inline bool decodeCommand(const uint8_t* data, size_t size, CommandView& out) {
  if (!data || size == 0) return false;
  if (size < FRAME_HEADER_SIZE || data[0] != 'G' || data[1] != 'B') {
    out = {0, {reinterpret_cast<const char*>(data), size}, false};
    return true;
  }
  const size_t payloadSize = static_cast<size_t>(data[10]) | (static_cast<size_t>(data[11]) << 8);
  if (data[2] != 1 || data[3] != FRAME_COMMAND || payloadSize > size - FRAME_HEADER_SIZE) return false;
  out = {static_cast<uint32_t>(data[6]) | (static_cast<uint32_t>(data[7]) << 8) |
             (static_cast<uint32_t>(data[8]) << 16) | (static_cast<uint32_t>(data[9]) << 24),
         {reinterpret_cast<const char*>(data + FRAME_HEADER_SIZE), payloadSize},
         true};
  return true;
}

inline size_t encodeFrame(uint8_t* out, size_t capacity, uint8_t type, uint32_t id, std::string_view payload) {
  if (!out || payload.size() > MAX_FRAME_SIZE - FRAME_HEADER_SIZE || capacity < FRAME_HEADER_SIZE + payload.size()) {
    return 0;
  }
  out[0] = 'G';
  out[1] = 'B';
  out[2] = 1;
  out[3] = type;
  out[4] = 0;
  out[5] = 0;
  out[6] = static_cast<uint8_t>(id);
  out[7] = static_cast<uint8_t>(id >> 8);
  out[8] = static_cast<uint8_t>(id >> 16);
  out[9] = static_cast<uint8_t>(id >> 24);
  out[10] = static_cast<uint8_t>(payload.size());
  out[11] = static_cast<uint8_t>(payload.size() >> 8);
  if (!payload.empty()) memcpy(out + FRAME_HEADER_SIZE, payload.data(), payload.size());
  return FRAME_HEADER_SIZE + payload.size();
}

inline size_t formatAp(char* out, size_t capacity, uint32_t timestamp, std::string_view bssid, std::string_view ssid,
                       int rssi, unsigned channel, const char* auth) {
  if (!out || capacity == 0 || bssid.size() != 17 || !auth) return 0;
  char hex[65];
  constexpr char digits[] = "0123456789abcdef";
  const size_t bytes = std::min<size_t>(ssid.size(), 32);
  for (size_t i = 0; i < bytes; ++i) {
    const auto value = static_cast<uint8_t>(ssid[i]);
    hex[i * 2] = digits[value >> 4];
    hex[i * 2 + 1] = digits[value & 15];
  }
  hex[bytes * 2] = '\0';
  const int length = snprintf(out, capacity, "WD:AP ts=%lu bssid=%.*s ssid_hex=%s rssi=%d ch=%u auth=%s hidden=%u\n",
                              static_cast<unsigned long>(timestamp), static_cast<int>(bssid.size()), bssid.data(), hex,
                              std::max(-128, std::min(0, rssi)), channel, auth, bytes == 0 ? 1u : 0u);
  return length > 0 && static_cast<size_t>(length) < capacity ? static_cast<size_t>(length) : 0;
}

inline size_t formatBt(char* out, size_t capacity, uint32_t timestamp, std::string_view mac, bool publicAddress,
                       int rssi, std::string_view name, int companyId, bool connectable) {
  if (!out || capacity == 0 || mac.size() != 17) return 0;
  char hex[49];
  constexpr char digits[] = "0123456789abcdef";
  const size_t bytes = std::min<size_t>(name.size(), 24);
  for (size_t i = 0; i < bytes; ++i) {
    const auto value = static_cast<uint8_t>(name[i]);
    hex[i * 2] = digits[value >> 4];
    hex[i * 2 + 1] = digits[value & 15];
  }
  hex[bytes * 2] = '\0';
  char company[5]{};
  if (companyId >= 0 && companyId <= 0xFFFF) snprintf(company, sizeof(company), "%04X", companyId);
  const int length = snprintf(out, capacity, "WD:BT ts=%lu mac=%.*s type=%s rssi=%d name_hex=%s mfg=%s conn=%u\n",
                              static_cast<unsigned long>(timestamp), static_cast<int>(mac.size()), mac.data(),
                              publicAddress ? "public" : "random", std::max(-128, std::min(0, rssi)), hex, company,
                              connectable ? 1u : 0u);
  return length > 0 && static_cast<size_t>(length) < capacity ? static_cast<size_t>(length) : 0;
}
}  // namespace wardrive_go
