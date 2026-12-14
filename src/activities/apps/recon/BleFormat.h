#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

// Pure formatting for the BLE scanner: UUID assigned-number lookup and value
// rendering. No NimBLE or display deps, so it is unit-tested natively.
namespace recon::ble {

inline constexpr int kReadPreviewBytes = 16;

// The 16-bit assigned-number code of a SIG UUID. NimBLE prints 16-bit UUIDs as
// "0x180a", 32-bit as "0x0000180a", and the SIG base 128-bit as the dashed form
// "0000180a-0000-1000-8000-00805f9b34fb". Returns "" for a custom 128-bit UUID
// (no assigned number), so callers fall back to the full UUID string.
inline std::string shortCode(const std::string& uuid) {
  if (uuid.size() == 6 && uuid[0] == '0' && uuid[1] == 'x') return uuid.substr(2, 4);
  if (uuid.size() == 10 && uuid[0] == '0' && uuid[1] == 'x') return uuid.substr(6, 4);
  if (uuid.size() == 36 && uuid.compare(8, 28, "-0000-1000-8000-00805f9b34fb") == 0) return uuid.substr(4, 4);
  return {};
}

inline const char* resolveServiceName(const std::string& uuid) {
  const std::string s = shortCode(uuid);
  if (s == "1800") return "Generic Access";
  if (s == "1801") return "Generic Attribute";
  if (s == "180a") return "Device Information";
  if (s == "180f") return "Battery Service";
  if (s == "1812") return "HID Service";
  if (s == "181a") return "Environmental Sensing";
  if (s == "181c") return "User Data";
  if (s == "1810") return "Blood Pressure";
  if (s == "1808") return "Glucose";
  if (s == "1809") return "Health Thermometer";
  if (s == "180d") return "Heart Rate";
  if (s == "fee0") return "Vendor (Xiaomi)";
  if (s == "fe95") return "Vendor (Xiaomi Mi)";
  return nullptr;
}

inline const char* resolveCharName(const std::string& uuid) {
  const std::string s = shortCode(uuid);
  if (s == "2a00") return "Device Name";
  if (s == "2a01") return "Appearance";
  if (s == "2a19") return "Battery Level";
  if (s == "2a24") return "Model Number";
  if (s == "2a25") return "Serial Number";
  if (s == "2a26") return "Firmware Rev";
  if (s == "2a27") return "Hardware Rev";
  if (s == "2a28") return "Software Rev";
  if (s == "2a29") return "Manufacturer";
  if (s == "2a37") return "Heart Rate Meas.";
  if (s == "2a6e") return "Temperature";
  if (s == "2a6f") return "Humidity";
  return nullptr;
}

inline std::string propertiesToString(uint8_t props) {
  std::string result;
  if (props & 0x02) result += "R";
  if (props & (0x08 | 0x04)) result += "W";
  if (props & 0x10) result += "N";
  if (props & 0x20) result += "I";
  return result;
}

// Hex, space-separated, truncated to kReadPreviewBytes with a trailing "...".
inline std::string bytesToHex(const uint8_t* data, int len) {
  const int limit = len > kReadPreviewBytes ? kReadPreviewBytes : len;
  std::string result;
  result.reserve(limit * 3 + 3);
  char buf[4];
  for (int i = 0; i < limit; i++) {
    snprintf(buf, sizeof(buf), "%02X", data[i]);
    result += buf;
    if (i + 1 < limit) result += ' ';
  }
  if (len > kReadPreviewBytes) result += "...";
  return result;
}

// The bytes as ASCII, or "" if any byte is non-printable.
inline std::string bytesToAsciiSafe(const uint8_t* data, int len) {
  for (int i = 0; i < len; i++) {
    if (data[i] < 32 || data[i] > 126) return {};
  }
  return std::string(reinterpret_cast<const char*>(data), static_cast<size_t>(len));
}

}  // namespace recon::ble
