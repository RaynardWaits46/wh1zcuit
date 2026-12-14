#include <gtest/gtest.h>

#include <cstdint>
#include <string>

#include "activities/apps/recon/SecuritySweep.h"

namespace {
using recon::sweep::cameraBrandForSsid;
using recon::sweep::isSkimmerOui;
}  // namespace

TEST(SecuritySweep, CameraBrandMatchesCaseInsensitiveSubstring) {
  EXPECT_STREQ(cameraBrandForSsid("MyWyzeCam"), "WYZE");
  EXPECT_STREQ(cameraBrandForSsid("reolink-5G"), "REOLINK");
  EXPECT_STREQ(cameraBrandForSsid("HIKVISION-DS2CD"), "HIKVISION");
}

TEST(SecuritySweep, CameraBrandRejectsOrdinarySsid) {
  EXPECT_EQ(cameraBrandForSsid("HomeNet"), nullptr);
  EXPECT_EQ(cameraBrandForSsid(""), nullptr);
}

TEST(SecuritySweep, SkimmerOuiMatchesKnownPrefix) {
  const uint8_t hit[] = {0x98, 0xD3, 0x31, 0xAA, 0xBB, 0xCC};
  EXPECT_TRUE(isSkimmerOui(hit));
  const uint8_t hit2[] = {0x00, 0x14, 0x03, 0x01, 0x02, 0x03};
  EXPECT_TRUE(isSkimmerOui(hit2));
}

TEST(SecuritySweep, SkimmerOuiRejectsOthersAndNull) {
  const uint8_t miss[] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
  EXPECT_FALSE(isSkimmerOui(miss));
  EXPECT_FALSE(isSkimmerOui(nullptr));
}
