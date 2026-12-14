#include <gtest/gtest.h>

#include <string>
#include <utility>
#include <vector>

#include "activities/apps/recon/PerimeterWatch.h"

namespace {
recon::PerimeterObservation ap(std::string bssid, std::string ssid = "", int32_t rssi = -60) {
  return {std::move(bssid), std::move(ssid), rssi, 1, 0};
}
}  // namespace

TEST(PerimeterWatch, CapturesUniqueBaselineBssids) {
  const auto baseline =
      recon::capturePerimeterBaseline({ap("AA:00:00:00:00:01"), ap("AA:00:00:00:00:01"), ap("AA:00:00:00:00:02")});
  EXPECT_EQ(baseline.bssids.size(), 2);
  EXPECT_FALSE(baseline.overflow);
}

TEST(PerimeterWatch, RecordsNewBssidWithSsidSignalAndTime) {
  std::vector<recon::PerimeterIntrusion> intrusions;
  const bool overflow =
      recon::appendPerimeterIntrusions({ap("AA:00:00:00:00:01", "Guest", -47)}, {}, intrusions, 12345);
  ASSERT_EQ(intrusions.size(), 1);
  EXPECT_FALSE(overflow);
  EXPECT_EQ(intrusions[0].bssid, "AA:00:00:00:00:01");
  EXPECT_EQ(intrusions[0].ssid, "Guest");
  EXPECT_EQ(intrusions[0].rssi, -47);
  EXPECT_EQ(intrusions[0].channel, 1);
  EXPECT_EQ(intrusions[0].encType, 0);
  EXPECT_EQ(intrusions[0].firstSeenMs, 12345);
}

TEST(PerimeterWatch, IgnoresBaselineAndRepeatedBssids) {
  const std::vector<std::string> baseline = {"AA:00:00:00:00:01"};
  std::vector<recon::PerimeterIntrusion> intrusions;
  const std::vector<recon::PerimeterObservation> scan = {ap("AA:00:00:00:00:01"), ap("AA:00:00:00:00:02", "First", -55),
                                                         ap("AA:00:00:00:00:02", "Again", -40)};
  EXPECT_FALSE(recon::appendPerimeterIntrusions(scan, baseline, intrusions, 1000));
  ASSERT_EQ(intrusions.size(), 1);
  EXPECT_EQ(intrusions[0].ssid, "First");
  EXPECT_EQ(intrusions[0].rssi, -55);
  EXPECT_EQ(intrusions[0].firstSeenMs, 1000);
  EXPECT_FALSE(recon::appendPerimeterIntrusions({ap("AA:00:00:00:00:02", "Later", -42)}, baseline, intrusions, 2000));
  ASSERT_EQ(intrusions.size(), 1);
  EXPECT_EQ(intrusions[0].ssid, "First");
  EXPECT_EQ(intrusions[0].rssi, -55);
  EXPECT_EQ(intrusions[0].firstSeenMs, 1000);
}

TEST(PerimeterWatch, FlagsBaselineAndIntrusionCaps) {
  std::vector<recon::PerimeterObservation> baselineScan;
  for (std::size_t i = 0; i < recon::MAX_PERIMETER_BASELINE + 1; ++i) {
    baselineScan.push_back(ap("BASE-" + std::to_string(i)));
  }
  const auto baseline = recon::capturePerimeterBaseline(baselineScan);
  EXPECT_EQ(baseline.bssids.size(), recon::MAX_PERIMETER_BASELINE);
  EXPECT_TRUE(baseline.overflow);

  std::vector<recon::PerimeterObservation> scan;
  for (std::size_t i = 0; i < recon::MAX_PERIMETER_INTRUSIONS + 1; ++i) {
    scan.push_back(ap("NEW-" + std::to_string(i)));
  }
  std::vector<recon::PerimeterIntrusion> intrusions;
  EXPECT_TRUE(recon::appendPerimeterIntrusions(scan, {}, intrusions, 2000));
  EXPECT_EQ(intrusions.size(), recon::MAX_PERIMETER_INTRUSIONS);
}
