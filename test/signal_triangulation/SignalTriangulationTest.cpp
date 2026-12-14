#include <gtest/gtest.h>

#include "activities/apps/recon/SignalTriangulation.h"

namespace {
using recon::triangulation::analyzeReadings;
using recon::triangulation::averageRssi;
using recon::triangulation::Reading;
}  // namespace

TEST(SignalTriangulation, PicksStrongestAndWeakest) {
  const Reading r[3] = {{-70, true}, {-55, true}, {-82, true}};
  const auto a = analyzeReadings(r, 3);
  EXPECT_EQ(a.strongest, 1);
  EXPECT_EQ(a.weakest, 2);
}

TEST(SignalTriangulation, FirstOccurrenceWinsOnTies) {
  const Reading r[3] = {{-60, true}, {-60, true}, {-60, true}};
  const auto a = analyzeReadings(r, 3);
  EXPECT_EQ(a.strongest, 0);
  EXPECT_EQ(a.weakest, 0);
}

TEST(SignalTriangulation, AveragesRssiAndGuardsZeroSamples) {
  EXPECT_EQ(averageRssi(-210, 3), -70);
  EXPECT_EQ(averageRssi(0, 0), 0);
}
