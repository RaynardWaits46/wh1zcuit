#include <gtest/gtest.h>

#include <array>
#include <vector>

#include "activities/apps/recon/NetworkMon.h"

namespace {
using recon::netmon::analyzeScan;
using recon::netmon::ApInfo;
using recon::netmon::countAlerts;
using recon::netmon::countFlagged;
using recon::netmon::Finding;
using recon::netmon::Threat;

constexpr uint8_t kOpen = 0;  // WIFI_AUTH_OPEN
constexpr uint8_t kWpa2 = 3;  // WIFI_AUTH_WPA2_PSK

std::array<uint8_t, 6> mac(uint8_t last) { return {0x00, 0x11, 0x22, 0x33, 0x44, last}; }

Threat threatFor(const std::vector<Finding>& f, const std::array<uint8_t, 6>& bssid) {
  for (const Finding& x : f) {
    if (x.bssid == bssid) return x.threat;
  }
  return Threat::None;
}
}  // namespace

// Two BSSIDs on one secured SSID: both are evil-twin candidates, neither is an
// open impersonator.
TEST(NetworkMonitor, DuplicateBssidFlagsBoth) {
  std::vector<ApInfo> aps = {
      {"HomeNet", mac(0x01), 6, -40, kWpa2},
      {"HomeNet", mac(0x02), 11, -70, kWpa2},
  };
  const auto f = analyzeScan(aps);
  EXPECT_EQ(threatFor(f, mac(0x01)), Threat::DuplicateBssid);
  EXPECT_EQ(threatFor(f, mac(0x02)), Threat::DuplicateBssid);
  EXPECT_EQ(countFlagged(f), 2);
  EXPECT_EQ(countAlerts(f), 0);
}

// An open AP sharing a secured SSID is the sharp evil-twin case: the open one is
// the impersonator, the secured one stays a plain duplicate.
TEST(NetworkMonitor, OpenImpersonatorEscalates) {
  std::vector<ApInfo> aps = {
      {"HomeNet", mac(0x01), 6, -45, kWpa2},
      {"HomeNet", mac(0x02), 6, -50, kOpen},
  };
  const auto f = analyzeScan(aps);
  EXPECT_EQ(threatFor(f, mac(0x01)), Threat::DuplicateBssid);
  EXPECT_EQ(threatFor(f, mac(0x02)), Threat::OpenImpersonator);
  EXPECT_EQ(countAlerts(f), 1);
}

// Distinct SSIDs are never flagged.
TEST(NetworkMonitor, UniqueSsidsClean) {
  std::vector<ApInfo> aps = {
      {"HomeNet", mac(0x01), 6, -40, kWpa2},
      {"CoffeeShop", mac(0x02), 1, -60, kOpen},
      {"Office5G", mac(0x03), 36, -55, kWpa2},
  };
  const auto f = analyzeScan(aps);
  EXPECT_EQ(countFlagged(f), 0);
}

// Hidden APs (empty SSID) are not grouped, even when several share the air.
TEST(NetworkMonitor, HiddenSsidsNotGrouped) {
  std::vector<ApInfo> aps = {
      {"", mac(0x01), 6, -40, kWpa2},
      {"", mac(0x02), 11, -70, kOpen},
  };
  const auto f = analyzeScan(aps);
  EXPECT_EQ(countFlagged(f), 0);
}

// A single AP is never flagged against itself.
TEST(NetworkMonitor, LoneApClean) {
  std::vector<ApInfo> aps = {{"HomeNet", mac(0x01), 6, -40, kWpa2}};
  const auto f = analyzeScan(aps);
  EXPECT_EQ(f.size(), 1u);
  EXPECT_EQ(f[0].threat, Threat::None);
}
