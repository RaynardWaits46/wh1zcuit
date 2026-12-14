#include <gtest/gtest.h>

#include <cstdint>
#include <string_view>

#include "ReconOui.h"

TEST(ReconOui, LooksUpCuratedOuiByMac) {
  const uint8_t mac[] = {0x00, 0x1A, 0x11, 0x12, 0x34, 0x56};

  EXPECT_EQ(recon::vendorForMac(mac), "Google");
}

TEST(ReconOui, LooksUpOuiValue) { EXPECT_EQ(recon::vendorForOui(0x246F28), "Espressif"); }

TEST(ReconOui, MarksLocallyAdministeredMacAsPrivate) {
  const uint8_t mac[] = {0x02, 0x1A, 0x11, 0x12, 0x34, 0x56};

  EXPECT_EQ(recon::vendorForMac(mac), "Randomized / private");
  EXPECT_EQ(recon::vendorForOui(0x021A11), "Randomized / private");
}

TEST(ReconOui, RejectsOutOfRangeOui) { EXPECT_EQ(recon::vendorForOui(0x1000000), "Unknown vendor"); }

TEST(ReconOui, LeavesUnlistedGlobalOuiUnknown) {
  const uint8_t mac[] = {0x00, 0x00, 0x01, 0x12, 0x34, 0x56};

  EXPECT_EQ(recon::vendorForMac(mac), "Unknown vendor");
}
