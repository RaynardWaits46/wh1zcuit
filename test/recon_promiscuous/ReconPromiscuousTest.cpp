#include <gtest/gtest.h>

#include "activities/apps/recon/ReconPromiscuous.h"

using recon::acceptsFrame;
using recon::FrameFilter;

TEST(ReconPromiscuous, MgmtOnlyAcceptsManagementFrames) { EXPECT_TRUE(acceptsFrame(FrameFilter::MgmtOnly, true)); }

TEST(ReconPromiscuous, MgmtOnlyRejectsOtherFrames) { EXPECT_FALSE(acceptsFrame(FrameFilter::MgmtOnly, false)); }

TEST(ReconPromiscuous, AllAcceptsEveryFrame) {
  EXPECT_TRUE(acceptsFrame(FrameFilter::All, true));
  EXPECT_TRUE(acceptsFrame(FrameFilter::All, false));
}
