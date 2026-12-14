#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <string>

// Pure helpers for the Phone Tether proximity alarm: validate and compare BLE
// MAC strings, decide when a paired phone counts as out of range, and label a
// signal strength. No radio or display deps, so these are unit-tested natively.
namespace recon::tether {

// A MAC string is 17 chars "XX:XX:XX:XX:XX:XX": hex pairs separated by colons.
inline bool isValidMacString(const std::string& mac) {
  if (mac.size() != 17) return false;
  for (std::size_t i = 0; i < mac.size(); i++) {
    if (i % 3 == 2) {
      if (mac[i] != ':') return false;
    } else if (!std::isxdigit(static_cast<unsigned char>(mac[i]))) {
      return false;
    }
  }
  return true;
}

// Case-insensitive equality of two MAC strings.
inline bool macMatches(const std::string& a, const std::string& b) {
  return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
           return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
         });
}

// The phone is lost once it has been seen at least once and then not seen again
// for longer than timeoutMs.
inline bool phoneLost(unsigned long lastSeen, unsigned long now, unsigned long timeoutMs) {
  return lastSeen > 0 && (now - lastSeen) > timeoutMs;
}

// Coarse proximity label from RSSI in dBm.
inline const char* proximityLabel(int rssi) {
  if (rssi >= -55) return "Near";
  if (rssi >= -70) return "Mid";
  if (rssi >= -85) return "Far";
  return "Weak";
}

}  // namespace recon::tether
