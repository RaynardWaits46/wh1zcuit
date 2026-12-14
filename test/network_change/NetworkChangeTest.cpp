#include <gtest/gtest.h>

#include <vector>

#include "activities/apps/recon/NetworkChange.h"

namespace {
recon::NetworkRecord ap(std::string bssid, std::string ssid, uint8_t channel, uint8_t encryption) {
  return {std::move(bssid), std::move(ssid), channel, encryption};
}
}  // namespace

TEST(NetworkChange, BaselineRoundTripsAwkwardSsids) {
  const std::vector<recon::NetworkRecord> expected = {
      ap("AA:00:00:00:00:01", "comma, quote\" and spaces", 6, 3),
      ap("AA:00:00:00:00:02", "", 11, 0),
      ap("AA:00:00:00:00:03", "line\nbreak", 1, 7),
  };
  const std::string serialized = recon::serializeNetworkRecords(expected);
  std::vector<recon::NetworkRecord> actual;
  ASSERT_TRUE(recon::parseNetworkRecords(serialized, actual));
  ASSERT_EQ(actual.size(), expected.size());
  for (std::size_t i = 0; i < expected.size(); ++i) {
    EXPECT_EQ(actual[i].bssid, expected[i].bssid);
    EXPECT_EQ(actual[i].ssid, expected[i].ssid);
    EXPECT_EQ(actual[i].channel, expected[i].channel);
    EXPECT_EQ(actual[i].encType, expected[i].encType);
  }
}

TEST(NetworkChange, RejectsMalformedBaseline) {
  std::vector<recon::NetworkRecord> records;
  EXPECT_FALSE(recon::parseNetworkRecords("NCH1:1\n5:AB", records));
  EXPECT_FALSE(recon::parseNetworkRecords("NCH1:201\n", records));
}

TEST(NetworkChange, FindsNewGoneAndChangedRecords) {
  const auto baseline = std::vector<recon::NetworkRecord>{
      ap("AA:00:00:00:00:01", "Old", 1, 3),
      ap("AA:00:00:00:00:02", "Gone", 6, 3),
  };
  const auto current = std::vector<recon::NetworkRecord>{
      ap("AA:00:00:00:00:01", "New", 11, 0),
      ap("AA:00:00:00:00:03", "New AP", 3, 4),
  };
  const recon::NetworkDiff diff = recon::diffAgainstBaseline(baseline, current);
  EXPECT_EQ(diff.newCount, 1);
  EXPECT_EQ(diff.goneCount, 1);
  EXPECT_EQ(diff.changedCount, 1);
  ASSERT_EQ(diff.entries.size(), 3);
  EXPECT_EQ(diff.entries[0].kind, recon::NetworkChangeEntry::Kind::Changed);
  EXPECT_TRUE(diff.entries[0].ssidChanged);
  EXPECT_TRUE(diff.entries[0].channelChanged);
  EXPECT_TRUE(diff.entries[0].encChanged);
  EXPECT_TRUE(diff.entries[0].encDowngraded);
  EXPECT_EQ(diff.entries[1].kind, recon::NetworkChangeEntry::Kind::New);
  EXPECT_EQ(diff.entries[2].kind, recon::NetworkChangeEntry::Kind::Gone);
}

TEST(NetworkChange, EmptyBaselineMakesEveryCurrentRecordNew) {
  const recon::NetworkDiff diff =
      recon::diffAgainstBaseline({}, {ap("AA:00:00:00:00:01", "", 1, 0), ap("AA:00:00:00:00:02", "AP", 6, 3)});
  EXPECT_EQ(diff.newCount, 2);
  EXPECT_EQ(diff.goneCount, 0);
  EXPECT_EQ(diff.changedCount, 0);
}

TEST(NetworkChange, EncryptionUpgradeIsNotDowngrade) {
  const recon::NetworkDiff diff =
      recon::diffAgainstBaseline({ap("AA:00:00:00:00:01", "AP", 1, 0)}, {ap("AA:00:00:00:00:01", "AP", 1, 3)});
  ASSERT_EQ(diff.entries.size(), 1);
  EXPECT_TRUE(diff.entries[0].encChanged);
  EXPECT_FALSE(diff.entries[0].encDowngraded);
}
