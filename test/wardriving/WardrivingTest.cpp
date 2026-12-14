#include <gtest/gtest.h>

#include <string>
#include <utility>
#include <vector>

#include "activities/apps/recon/Wardriving.h"

namespace {
recon::WardriveObservation ap(std::string bssid, std::string ssid = "", int32_t rssi = -60) {
  return {std::move(ssid), std::move(bssid), rssi, 6, 3};
}
}  // namespace

TEST(Wardriving, AppendsNewBssidAndReportsAddedCount) {
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  bool overflow = false;
  EXPECT_EQ(recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "Guest", -48)}, 1200, networks, added, overflow), 1);
  ASSERT_EQ(networks.size(), 1);
  ASSERT_EQ(added.size(), 1);
  EXPECT_FALSE(overflow);
  EXPECT_EQ(networks[0].ssid, "Guest");
  EXPECT_EQ(networks[0].bssid, "AA:00:00:00:00:01");
  EXPECT_EQ(networks[0].rssi, -48);
  EXPECT_EQ(networks[0].channel, 6);
  EXPECT_EQ(networks[0].encType, 3);
  EXPECT_EQ(networks[0].firstSeenMs, 1200);
  EXPECT_EQ(networks[0].lastSeenMs, 1200);
}

TEST(Wardriving, ResightUpdatesSignalAndLastSeenWithoutDuplicating) {
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  bool overflow = false;
  recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "Guest", -70)}, 1200, networks, added, overflow);
  added.clear();
  EXPECT_EQ(recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "Guest", -42)}, 5400, networks, added, overflow), 0);
  ASSERT_EQ(networks.size(), 1);
  EXPECT_TRUE(added.empty());
  EXPECT_EQ(networks[0].rssi, -42);
  EXPECT_EQ(networks[0].firstSeenMs, 1200);
  EXPECT_EQ(networks[0].lastSeenMs, 5400);
  EXPECT_FALSE(overflow);
}

TEST(Wardriving, CapsNetworksAndFlagsOverflow) {
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  std::vector<recon::WardriveObservation> observations;
  observations.reserve(recon::MAX_WARDRIVE_NETWORKS + 1);
  for (std::size_t i = 0; i <= recon::MAX_WARDRIVE_NETWORKS; i++) {
    observations.push_back(ap("AP-" + std::to_string(i)));
  }

  bool overflow = false;
  EXPECT_EQ(recon::mergeWardriveScan(observations, 9000, networks, added, overflow), recon::MAX_WARDRIVE_NETWORKS);
  EXPECT_EQ(networks.size(), recon::MAX_WARDRIVE_NETWORKS);
  EXPECT_EQ(added.size(), recon::MAX_WARDRIVE_NETWORKS);
  EXPECT_TRUE(overflow);
}

TEST(Wardriving, DuplicateBssidWithinScanUpdatesNewEntryOnlyOnce) {
  std::vector<recon::SeenNetwork> networks;
  std::vector<recon::SeenNetwork> added;
  bool overflow = false;
  EXPECT_EQ(recon::mergeWardriveScan({ap("AA:00:00:00:00:01", "First", -60), ap("AA:00:00:00:00:01", "Later", -45)},
                                     3000, networks, added, overflow),
            1);
  ASSERT_EQ(networks.size(), 1);
  ASSERT_EQ(added.size(), 1);
  EXPECT_EQ(networks[0].ssid, "First");
  EXPECT_EQ(networks[0].rssi, -45);
  EXPECT_EQ(networks[0].firstSeenMs, 3000);
  EXPECT_EQ(networks[0].lastSeenMs, 3000);
}
