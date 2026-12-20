#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "CaptivePortalLogic.h"
#include "ReconCsv.h"

TEST(CaptivePortalLogicTest, AcceptsVariableValuesOnlyAfterConsentAndWithinBounds) {
  EXPECT_TRUE(captive_portal::acceptsTestSubmission("yes", "lab-user", "sample-passphrase"));
  EXPECT_TRUE(captive_portal::acceptsTestSubmission("yes", "user,with,commas", "quote\"and newline\n"));
  EXPECT_FALSE(captive_portal::acceptsTestSubmission("", "lab-user", "sample-passphrase"));
  EXPECT_FALSE(captive_portal::acceptsTestSubmission("yes", "", "sample-passphrase"));
  EXPECT_FALSE(captive_portal::acceptsTestSubmission("yes", "lab-user", ""));
  EXPECT_FALSE(captive_portal::acceptsTestSubmission("yes", std::string_view("user\0hidden", 11), "pass"));
  EXPECT_TRUE(captive_portal::acceptsTestSubmission("yes", std::string(captive_portal::kMaxTestFieldBytes, 'u'),
                                                    "sample-passphrase"));
  EXPECT_FALSE(captive_portal::acceptsTestSubmission("yes", std::string(captive_portal::kMaxTestFieldBytes + 1, 'u'),
                                                     "sample-passphrase"));
}

TEST(CaptivePortalLogicTest, AcceptsOnlySimpleHtmlFilenames) {
  EXPECT_TRUE(captive_portal::isSafeHtmlFilename("lab-page.html"));
  EXPECT_TRUE(captive_portal::isSafeHtmlFilename("Demo_2.HTML"));
  EXPECT_FALSE(captive_portal::isSafeHtmlFilename("../lab-page.html"));
  EXPECT_FALSE(captive_portal::isSafeHtmlFilename("subdir/page.html"));
  EXPECT_FALSE(captive_portal::isSafeHtmlFilename(".hidden.html"));
  EXPECT_FALSE(captive_portal::isSafeHtmlFilename("page.htm"));
}

TEST(CaptivePortalLogicTest, ValidatesSsidBytes) {
  EXPECT_TRUE(captive_portal::isValidSsid("Lab Network"));
  EXPECT_TRUE(captive_portal::isValidSsid(std::string(32, 'x')));
  EXPECT_FALSE(captive_portal::isValidSsid(""));
  EXPECT_FALSE(captive_portal::isValidSsid(std::string(33, 'x')));
  EXPECT_FALSE(captive_portal::isValidSsid(std::string_view("Lab\0Hidden", 10)));
  EXPECT_FALSE(captive_portal::isValidSsid("Lab\nNetwork"));
}

TEST(CaptivePortalLogicTest, BoundsCustomFormFields) {
  EXPECT_TRUE(captive_portal::acceptsCustomField("email", "test@example.invalid"));
  EXPECT_TRUE(captive_portal::acceptsCustomField("note", ""));
  EXPECT_FALSE(captive_portal::acceptsCustomField("", "value"));
  EXPECT_FALSE(captive_portal::acceptsCustomField(std::string(65, 'n'), "value"));
  EXPECT_FALSE(captive_portal::acceptsCustomField("name", std::string(257, 'v')));
  EXPECT_FALSE(captive_portal::acceptsCustomField("name", std::string_view("one\0two", 7)));
}

TEST(CaptivePortalLogicTest, ParsesOnlyBoundedUrlEncodedFormFields) {
  std::vector<captive_portal::CustomField> fields;
  ASSERT_TRUE(captive_portal::parseCustomForm("first+name=Lab+User&note=a%26b%3Dc&blank=", fields));
  ASSERT_EQ(fields.size(), 3);
  EXPECT_EQ(fields[0], (captive_portal::CustomField{"first name", "Lab User"}));
  EXPECT_EQ(fields[1], (captive_portal::CustomField{"note", "a&b=c"}));
  EXPECT_EQ(fields[2], (captive_portal::CustomField{"blank", ""}));
  EXPECT_FALSE(captive_portal::parseCustomForm("name=%00", fields));
  EXPECT_FALSE(captive_portal::parseCustomForm("name=%ZZ", fields));
  EXPECT_FALSE(captive_portal::parseCustomForm("name", fields));
  EXPECT_FALSE(captive_portal::parseCustomForm("name=value&", fields));
  EXPECT_FALSE(captive_portal::parseCustomForm("name=" + std::string(257, 'x'), fields));
  EXPECT_FALSE(captive_portal::parseCustomForm(std::string(captive_portal::kMaxCustomBodyBytes + 1, 'x'), fields));
  std::string tooMany;
  for (int i = 0; i < 17; ++i) tooMany += (i == 0 ? "" : "&") + std::string("f=");
  EXPECT_FALSE(captive_portal::parseCustomForm(tooMany, fields));
}

TEST(CaptivePortalLogicTest, CSVFieldsKeepArbitraryInputInsideOneColumn) {
  EXPECT_EQ(recon::csvField("user,one"), "\"user,one\"");
  EXPECT_EQ(recon::csvField("say \"hi\""), "\"say \"\"hi\"\"\"");
  EXPECT_EQ(recon::csvField("first\nsecond"), "\"first\nsecond\"");
}
