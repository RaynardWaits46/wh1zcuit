#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "activities/apps/recon/ApHistory.h"

namespace {
recon::ApObservation ap(std::string bssid, std::string ssid, const uint8_t channel, const uint8_t encType,
                        const int32_t rssi) {
  return {std::move(ssid), std::move(bssid), channel, encType, rssi};
}
}  // namespace

TEST(ApHistory, AppendsNewBssid) {
  std::vector<recon::ApHistoryEntry> history;
  const std::vector<recon::ApObservation> observed = {ap("AA:BB:CC:00:00:01", "Reader WiFi", 6, 4, -55)};

  EXPECT_TRUE(recon::mergeApHistory(observed, 1200, history));

  ASSERT_EQ(history.size(), 1);
  EXPECT_EQ(history[0].bssid, "AA:BB:CC:00:00:01");
  EXPECT_EQ(history[0].ssid, "Reader WiFi");
  EXPECT_EQ(history[0].channel, 6);
  EXPECT_EQ(history[0].encType, 4);
  EXPECT_EQ(history[0].firstSeenMs, 1200);
  EXPECT_EQ(history[0].lastSeenMs, 1200);
  EXPECT_EQ(history[0].rssiNow, -55);
  EXPECT_EQ(history[0].rssiBest, -55);
  EXPECT_EQ(history[0].timesSeen, 1);
}

TEST(ApHistory, UpdatesRepeatedBssidOncePerScan) {
  std::vector<recon::ApHistoryEntry> history;
  ASSERT_TRUE(recon::mergeApHistory({ap("AA:BB:CC:00:00:01", "AP", 1, 0, -70)}, 1000, history));

  const std::vector<recon::ApObservation> observed = {ap("AA:BB:CC:00:00:01", "AP", 1, 0, -52),
                                                      ap("AA:BB:CC:00:00:01", "AP", 1, 0, -53)};
  EXPECT_TRUE(recon::mergeApHistory(observed, 9000, history));

  ASSERT_EQ(history.size(), 1);
  EXPECT_EQ(history[0].timesSeen, 2);
  EXPECT_EQ(history[0].lastSeenMs, 9000);
  EXPECT_EQ(history[0].rssiNow, -53);
  EXPECT_EQ(history[0].rssiBest, -52);
}

TEST(ApHistory, TracksStrongestRssi) {
  std::vector<recon::ApHistoryEntry> history;
  ASSERT_TRUE(recon::mergeApHistory({ap("AA:BB:CC:00:00:01", "AP", 1, 0, -41)}, 1000, history));
  ASSERT_TRUE(recon::mergeApHistory({ap("AA:BB:CC:00:00:01", "AP", 1, 0, -68)}, 2000, history));

  EXPECT_EQ(history[0].rssiNow, -68);
  EXPECT_EQ(history[0].rssiBest, -41);
}

TEST(ApHistory, RecordsSsidAndChannelChanges) {
  std::vector<recon::ApHistoryEntry> history;
  ASSERT_TRUE(recon::mergeApHistory({ap("AA:BB:CC:00:00:01", "First", 1, 0, -60)}, 1000, history));
  ASSERT_TRUE(recon::mergeApHistory({ap("AA:BB:CC:00:00:01", "Second", 11, 0, -60)}, 2000, history));
  ASSERT_TRUE(recon::mergeApHistory({ap("AA:BB:CC:00:00:01", "First", 1, 0, -60)}, 3000, history));

  EXPECT_TRUE(history[0].ssidChanged);
  EXPECT_TRUE(history[0].channelChanged);
  EXPECT_EQ(history[0].ssid, "First");
  EXPECT_EQ(history[0].channel, 1);
}

TEST(ApHistory, PreservesHiddenSsid) {
  std::vector<recon::ApHistoryEntry> history;

  ASSERT_TRUE(recon::mergeApHistory({ap("AA:BB:CC:00:00:01", "", 1, 0, -60)}, 1000, history));

  ASSERT_EQ(history.size(), 1);
  EXPECT_TRUE(history[0].ssid.empty());
}
