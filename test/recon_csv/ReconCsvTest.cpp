#include <gtest/gtest.h>

#include <string>

#include "activities/apps/recon/ReconCsv.h"

using recon::csvField;

TEST(ReconCsv, PlainUnquoted) {
  EXPECT_EQ(csvField("MyPhone"), "MyPhone");
  EXPECT_EQ(csvField(""), "");
  EXPECT_EQ(csvField("AA:BB:CC:DD:EE:FF"), "AA:BB:CC:DD:EE:FF");
}

TEST(ReconCsv, QuotesSpecials) {
  EXPECT_EQ(csvField("Bose, QC"), "\"Bose, QC\"");
  EXPECT_EQ(csvField("line1\nline2"), "\"line1\nline2\"");
  EXPECT_EQ(csvField("carriage\rreturn"), "\"carriage\rreturn\"");
}

TEST(ReconCsv, DoublesEmbeddedQuotes) { EXPECT_EQ(csvField("Say \"hi\""), "\"Say \"\"hi\"\"\""); }
