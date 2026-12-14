#include <gtest/gtest.h>

#include <cstdint>

#include "activities/apps/recon/CrowdDensity.h"

namespace {
constexpr uint32_t kWindowMs = 300000;

recon::CrowdDeviceRecord device(const uint8_t id, const uint32_t lastSeenMs) {
  return {{0x02, 0, 0, 0, 0, id}, lastSeenMs};
}
}  // namespace

TEST(CrowdDensity, CountsDistinctMacsSeenWithinWindow) {
  const recon::CrowdDeviceRecord devices[] = {device(1, 1000), device(1, 2000), device(2, 3000), device(3, 100)};

  const auto estimate = recon::estimateCrowdDensity(devices, 4, 300100, kWindowMs);

  EXPECT_EQ(estimate.probingDeviceCount, 2);
  EXPECT_FALSE(estimate.incomplete);
}

TEST(CrowdDensity, ExpiresAtWindowBoundary) {
  const recon::CrowdDeviceRecord devices[] = {device(1, 1000), device(2, 1001)};

  const auto estimate = recon::estimateCrowdDensity(devices, 2, 301000, kWindowMs);

  EXPECT_EQ(estimate.probingDeviceCount, 1);
}

TEST(CrowdDensity, HandlesMillisRollover) {
  const recon::CrowdDeviceRecord devices[] = {device(1, UINT32_MAX - 20), device(2, UINT32_MAX - 500)};

  const auto estimate = recon::estimateCrowdDensity(devices, 2, 40, 100);

  EXPECT_EQ(estimate.probingDeviceCount, 1);
}

TEST(CrowdDensity, PreservesIncompleteTrackingFlag) {
  const auto estimate = recon::estimateCrowdDensity(nullptr, 0, 1000, kWindowMs, true);

  EXPECT_EQ(estimate.probingDeviceCount, 0);
  EXPECT_TRUE(estimate.incomplete);
}
