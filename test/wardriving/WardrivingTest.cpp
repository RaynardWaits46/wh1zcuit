#include <gtest/gtest.h>

#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "activities/apps/recon/Wardriving.h"

namespace {
recon::WardriveObservation ap(std::string bssid, std::string ssid = "", int32_t rssi = -60) {
  return {std::move(ssid), std::move(bssid), rssi, 6, 3};
}

std::string macFor(std::size_t i) {
  char mac[18];
  snprintf(mac, sizeof(mac), "AA:00:00:%02X:%02X:%02X", static_cast<unsigned>((i >> 16) & 0xFF),
           static_cast<unsigned>((i >> 8) & 0xFF), static_cast<unsigned>(i & 0xFF));
  return mac;
}

recon::BssidSet setWithSlots(std::size_t slots) {
  recon::BssidSet set;
  EXPECT_TRUE(set.reserve(slots));
  return set;
}
}  // namespace

TEST(Wardriving, ParsesBssidKey) {
  EXPECT_EQ(recon::bssidKey("AA:BB:CC:DD:EE:FF"), 0xAABBCCDDEEFFULL);
  EXPECT_EQ(recon::bssidKey("aa:bb:cc:dd:ee:ff"), 0xAABBCCDDEEFFULL);
  EXPECT_EQ(recon::bssidKey("AA-BB-CC-DD-EE-FF"), 0u);
  EXPECT_EQ(recon::bssidKey("AP-1"), 0u);
}

TEST(Wardriving, AppendsNewBssidAndReportsAddedCount) {
  recon::BssidSet logged = setWithSlots(64);
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  bool overflow = false;
  EXPECT_EQ(recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "Guest", -48)}, 1200, logged, networks, added, overflow),
            1);
  ASSERT_EQ(networks.size(), 1);
  ASSERT_EQ(added.size(), 1);
  EXPECT_FALSE(overflow);
  EXPECT_EQ(logged.size(), 1);
  EXPECT_EQ(networks[0].ssid, "Guest");
  EXPECT_EQ(networks[0].bssid, "AA:00:00:00:00:01");
  EXPECT_EQ(networks[0].rssi, -48);
  EXPECT_EQ(networks[0].channel, 6);
  EXPECT_EQ(networks[0].encType, 3);
  EXPECT_EQ(networks[0].firstSeenMs, 1200);
  EXPECT_EQ(networks[0].lastSeenMs, 1200);
}

TEST(Wardriving, ResightUpdatesSignalAndLastSeenWithoutDuplicating) {
  recon::BssidSet logged = setWithSlots(64);
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  bool overflow = false;
  recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "Guest", -70)}, 1200, logged, networks, added, overflow);
  EXPECT_EQ(recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "Guest", -42)}, 5400, logged, networks, added, overflow),
            0);
  ASSERT_EQ(networks.size(), 1);
  EXPECT_TRUE(added.empty());
  EXPECT_EQ(networks[0].rssi, -42);
  EXPECT_EQ(networks[0].firstSeenMs, 1200);
  EXPECT_EQ(networks[0].lastSeenMs, 5400);
  EXPECT_FALSE(overflow);
}

TEST(Wardriving, LogKeepsGrowingPastTheScreenList) {
  recon::BssidSet logged = setWithSlots(4096);
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  std::vector<recon::WardriveObservation> observations;
  const std::size_t total = recon::MAX_WARDRIVE_NETWORKS + 200;
  for (std::size_t i = 0; i < total; i++) observations.push_back(ap(macFor(i)));

  bool overflow = false;
  EXPECT_EQ(recon::mergeWardriveScan(observations, 9000, logged, networks, added, overflow), total);
  EXPECT_EQ(networks.size(), recon::MAX_WARDRIVE_NETWORKS);
  EXPECT_EQ(added.size(), total);
  EXPECT_EQ(logged.size(), total);
  EXPECT_FALSE(overflow);

  // A repeat of a network past the screen list is still recognized as logged.
  EXPECT_EQ(recon::mergeWardriveScan({ap(macFor(total - 1))}, 9500, logged, networks, added, overflow), 0);
}

TEST(Wardriving, FlagsOverflowWhenLogTableIsFull) {
  recon::BssidSet logged = setWithSlots(16);  // holds 12
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  std::vector<recon::WardriveObservation> observations;
  for (std::size_t i = 0; i < 20; i++) observations.push_back(ap(macFor(i)));

  bool overflow = false;
  EXPECT_EQ(recon::mergeWardriveScan(observations, 9000, logged, networks, added, overflow), logged.limit());
  EXPECT_EQ(logged.size(), 12);
  EXPECT_TRUE(overflow);
}

TEST(Wardriving, DuplicateBssidWithinScanUpdatesNewEntryOnlyOnce) {
  recon::BssidSet logged = setWithSlots(64);
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  bool overflow = false;
  EXPECT_EQ(recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "First", -60), ap("AA:00:00:00:00:01", "Later", -45)},
                                     3000, logged, networks, added, overflow),
            1);
  ASSERT_EQ(networks.size(), 1);
  ASSERT_EQ(added.size(), 1);
  EXPECT_EQ(networks[0].ssid, "First");
  EXPECT_EQ(networks[0].rssi, -45);
  EXPECT_EQ(networks[0].firstSeenMs, 3000);
  EXPECT_EQ(networks[0].lastSeenMs, 3000);
}
