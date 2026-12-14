#pragma once

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <string>

// Pure classifiers for the Security Sweep counter-surveillance tile: recognize a
// camera access point from its SSID brand, and a known payment-skimmer module
// from its MAC OUI. BLE tracker classification is shared from TrackerDetect.h.
// No radio or display deps, so these are unit-tested natively.
namespace recon::sweep {

enum class Severity : uint8_t { Info, Warning, Critical };

// Brand substrings seen in consumer IP-camera SSIDs. Match is case-insensitive;
// returns the matched brand token (static storage) or nullptr.
inline const char* cameraBrandForSsid(const std::string& ssid) {
  static constexpr const char* kPatterns[] = {"IPCAM", "HIKAM",   "YI-",       "EZVIZ", "WYZE",
                                              "TAPO",  "REOLINK", "HIKVISION", "DAHUA"};
  std::string upper(ssid.size(), '\0');
  std::transform(ssid.begin(), ssid.end(), upper.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  const auto it = std::find_if(std::begin(kPatterns), std::end(kPatterns),
                               [&upper](const char* pattern) { return upper.find(pattern) != std::string::npos; });
  return it != std::end(kPatterns) ? *it : nullptr;
}

// First-three-byte OUIs flagged as payment-skimmer modules.
inline bool isSkimmerOui(const uint8_t* mac) {
  if (!mac) return false;
  static constexpr std::array<std::array<uint8_t, 3>, 3> kOuis = {
      {{0x00, 0x14, 0x03}, {0x20, 0x15, 0x05}, {0x98, 0xD3, 0x31}}};
  return std::any_of(kOuis.begin(), kOuis.end(), [mac](const std::array<uint8_t, 3>& oui) {
    return mac[0] == oui[0] && mac[1] == oui[1] && mac[2] == oui[2];
  });
}

}  // namespace recon::sweep
