#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

// Pure rogue-AP / evil-twin analysis for the Network Monitor. Given one passive
// WiFi scan (SSID, BSSID, channel, auth mode per AP), flag any SSID advertised
// by more than one BSSID (evil-twin candidate) and, more sharply, an open AP
// sharing a named SSID with an encrypted one (an impersonator a client could
// auto-join). No WiFi or display deps, so it is unit-tested natively.
namespace recon::netmon {

// Ordered by severity; higher is worse (see severity()).
enum class Threat : uint8_t { None, DuplicateBssid, OpenImpersonator };

struct ApInfo {
  std::string ssid;              // decoded SSID; empty for hidden
  std::array<uint8_t, 6> bssid;  // AP MAC
  uint8_t channel;
  int8_t rssi;
  uint8_t authMode;  // wifi_auth_mode_t; 0 == WIFI_AUTH_OPEN
};

struct Finding {
  std::string ssid;
  std::array<uint8_t, 6> bssid;
  uint8_t channel;
  int8_t rssi;
  uint8_t authMode;
  Threat threat;
};

inline bool isOpen(uint8_t authMode) { return authMode == 0; }  // WIFI_AUTH_OPEN

inline int severity(Threat threat) {
  switch (threat) {
    case Threat::OpenImpersonator:
      return 2;
    case Threat::DuplicateBssid:
      return 1;
    case Threat::None:
    default:
      return 0;
  }
}

// Classify every AP in a single scan, preserving input order. A hidden SSID
// (empty) is never grouped: a shared empty name is not an impersonation signal.
// An SSID is a DuplicateBssid when >=2 distinct BSSIDs advertise it; it escalates
// to OpenImpersonator for the open AP when a secured AP shares that same SSID
// (the classic evil-twin / captive-portal setup). Duplicate SSIDs alone can be a
// legitimate multi-AP or mesh network, so the caller presents them for review.
inline std::vector<Finding> analyzeScan(const std::vector<ApInfo>& aps) {
  std::vector<Finding> findings;
  findings.reserve(aps.size());
  for (const ApInfo& ap : aps) {
    Threat threat = Threat::None;
    if (!ap.ssid.empty()) {
      bool otherBssidSameSsid = false;
      bool secureSibling = false;
      for (const ApInfo& other : aps) {
        if (other.ssid != ap.ssid || other.bssid == ap.bssid) continue;
        otherBssidSameSsid = true;
        if (!isOpen(other.authMode)) secureSibling = true;
      }
      if (otherBssidSameSsid) {
        threat = (isOpen(ap.authMode) && secureSibling) ? Threat::OpenImpersonator : Threat::DuplicateBssid;
      }
    }
    findings.push_back(Finding{ap.ssid, ap.bssid, ap.channel, ap.rssi, ap.authMode, threat});
  }
  return findings;
}

inline int countFlagged(const std::vector<Finding>& findings) {
  return static_cast<int>(
      std::count_if(findings.begin(), findings.end(), [](const Finding& f) { return f.threat != Threat::None; }));
}

inline int countAlerts(const std::vector<Finding>& findings) {
  return static_cast<int>(std::count_if(findings.begin(), findings.end(),
                                        [](const Finding& f) { return f.threat == Threat::OpenImpersonator; }));
}

inline const char* threatName(Threat threat) {
  switch (threat) {
    case Threat::OpenImpersonator:
      return "OPEN TWIN";
    case Threat::DuplicateBssid:
      return "DUP SSID";
    case Threat::None:
    default:
      return "";
  }
}

}  // namespace recon::netmon
