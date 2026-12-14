#include <gtest/gtest.h>

#include <cstdint>

#include "activities/apps/recon/GhostMode.h"

namespace {
using recon::ghost::deadManExpired;
using recon::ghost::makeLocallyAdministered;
using recon::ghost::nextDeadManMinutes;
}  // namespace

TEST(GhostMode, MakesLocallyAdministeredUnicast) {
  uint8_t a[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
  makeLocallyAdministered(a);
  EXPECT_EQ(a[0] & 0x02, 0x02);  // locally administered bit set
  EXPECT_EQ(a[0] & 0x01, 0x00);  // multicast bit clear (unicast)
  uint8_t b[6] = {0xFF, 0, 0, 0, 0, 0};
  makeLocallyAdministered(b);
  EXPECT_EQ(b[0], 0xFE);  // 0xFF -> clear multicast, keep LA
  uint8_t c[6] = {0x01, 0, 0, 0, 0, 0};
  makeLocallyAdministered(c);
  EXPECT_EQ(c[0], 0x02);  // multicast-only -> LA unicast
}

TEST(GhostMode, DeadManFiresAtTimeout) {
  EXPECT_FALSE(deadManExpired(1000, 1000 + 29999, 30000));
  EXPECT_TRUE(deadManExpired(1000, 1000 + 30000, 30000));
  EXPECT_TRUE(deadManExpired(1000, 1000 + 40000, 30000));
}

TEST(GhostMode, DeadManTimerCycles) {
  EXPECT_EQ(nextDeadManMinutes(5), 15);
  EXPECT_EQ(nextDeadManMinutes(15), 30);
  EXPECT_EQ(nextDeadManMinutes(30), 60);
  EXPECT_EQ(nextDeadManMinutes(60), 5);
}
