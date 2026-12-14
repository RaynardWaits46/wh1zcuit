#include <gtest/gtest.h>

#include "activities/apps/recon/TrackerDetect.h"

namespace {
using recon::trackers::identifyTracker;
using recon::trackers::isFollower;
using recon::trackers::kFollowTimeMs;
using recon::trackers::TrackerType;
}  // namespace

TEST(TrackerDetect, AppleAirTagVsFindMy) {
  const uint8_t airtag[] = {0x4C, 0x00, 0x12, 0x19, 0x10};  // Apple, advType 0x12, [3]==0x19
  EXPECT_EQ(identifyTracker(airtag, sizeof(airtag), ""), TrackerType::AppleAirTag);
  const uint8_t findmy[] = {0x4C, 0x00, 0x12, 0x00};  // Apple, advType 0x12, [3]!=0x19
  EXPECT_EQ(identifyTracker(findmy, sizeof(findmy), ""), TrackerType::AppleFindMy);
}

TEST(TrackerDetect, SamsungByCompanyId) {
  const uint8_t smarttag[] = {0x75, 0x00, 0x01};  // company 0x0075
  EXPECT_EQ(identifyTracker(smarttag, sizeof(smarttag), ""), TrackerType::SamsungSmartTag);
}

TEST(TrackerDetect, TileAndGoogleByService) {
  EXPECT_EQ(identifyTracker(nullptr, 0, "0000feed-0000-1000-8000-00805f9b34fb"), TrackerType::Tile);
  EXPECT_EQ(identifyTracker(nullptr, 0, "0xfe2c"), TrackerType::GoogleFinder);
}

TEST(TrackerDetect, IgnoresNonTrackers) {
  const uint8_t other[] = {0xFF, 0xFF, 0x01};  // unknown company
  EXPECT_EQ(identifyTracker(other, sizeof(other), ""), TrackerType::None);
  EXPECT_EQ(identifyTracker(nullptr, 0, ""), TrackerType::None);
}

TEST(TrackerDetect, FollowerNeedsSightingsAndSpan) {
  EXPECT_TRUE(isFollower(3, 0, kFollowTimeMs));
  EXPECT_FALSE(isFollower(2, 0, kFollowTimeMs));      // too few sightings
  EXPECT_FALSE(isFollower(5, 0, kFollowTimeMs - 1));  // span too short
}
