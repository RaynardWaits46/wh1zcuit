#include <gtest/gtest.h>

#include <string>

#include "activities/apps/recon/PhoneTether.h"

namespace {
using recon::tether::isValidMacString;
using recon::tether::macMatches;
using recon::tether::phoneLost;
using recon::tether::proximityLabel;
}  // namespace

TEST(PhoneTether, ValidatesMacStrings) {
  EXPECT_TRUE(isValidMacString("A1:B2:C3:D4:E5:F6"));
  EXPECT_FALSE(isValidMacString("A1:B2:C3:D4:E5"));     // too short
  EXPECT_FALSE(isValidMacString("A1-B2-C3-D4-E5-F6"));  // wrong separator
  EXPECT_FALSE(isValidMacString("G1:B2:C3:D4:E5:F6"));  // non-hex
  EXPECT_FALSE(isValidMacString(""));
}

TEST(PhoneTether, MacMatchIsCaseInsensitive) {
  EXPECT_TRUE(macMatches("a1:b2:c3:d4:e5:f6", "A1:B2:C3:D4:E5:F6"));
  EXPECT_FALSE(macMatches("a1:b2:c3:d4:e5:f6", "a1:b2:c3:d4:e5:f7"));
}

TEST(PhoneTether, LostOnlyAfterSeenThenTimedOut) {
  EXPECT_FALSE(phoneLost(0, 100000, 15000));      // never seen
  EXPECT_FALSE(phoneLost(90000, 100000, 15000));  // seen 10s ago, within window
  EXPECT_TRUE(phoneLost(80000, 100000, 15000));   // seen 20s ago, past window
}

TEST(PhoneTether, ProximityLabels) {
  EXPECT_STREQ(proximityLabel(-40), "Near");
  EXPECT_STREQ(proximityLabel(-65), "Mid");
  EXPECT_STREQ(proximityLabel(-80), "Far");
  EXPECT_STREQ(proximityLabel(-95), "Weak");
}
