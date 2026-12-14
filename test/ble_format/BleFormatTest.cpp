#include <gtest/gtest.h>

#include <cstdint>
#include <string>

#include "activities/apps/recon/BleFormat.h"

using namespace recon::ble;

TEST(BleFormat, ShortCodeFromNimbleShortUuid) {
  // NimBLE renders 16-bit UUIDs as "0x180a".
  EXPECT_EQ(shortCode("0x180a"), "180a");
  EXPECT_EQ(shortCode("0x2a19"), "2a19");
}

TEST(BleFormat, ShortCodeFromSigBase128BitUuid) {
  EXPECT_EQ(shortCode("0000180a-0000-1000-8000-00805f9b34fb"), "180a");
}

TEST(BleFormat, ShortCodeFrom32BitUuid) {
  // NimBLE renders a 32-bit UUID as "0x0000180a"; the assigned number is the low word.
  EXPECT_EQ(shortCode("0x0000180a"), "180a");
}

TEST(BleFormat, ShortCodeCustom128BitIsEmpty) {
  // A non-SIG 128-bit UUID has no assigned number, so callers use the full string.
  EXPECT_EQ(shortCode("12345678-1234-1234-1234-123456789abc"), "");
  EXPECT_EQ(resolveServiceName("12345678-1234-1234-1234-123456789abc"), nullptr);
}

TEST(BleFormat, ShortCodeTooShortIsEmpty) {
  EXPECT_EQ(shortCode("0x12"), "");
  EXPECT_EQ(shortCode(""), "");
}

TEST(BleFormat, ResolveNamesAcrossBothFormats) {
  EXPECT_STREQ(resolveServiceName("0x180f"), "Battery Service");
  EXPECT_STREQ(resolveServiceName("0000180f-0000-1000-8000-00805f9b34fb"), "Battery Service");
  EXPECT_STREQ(resolveCharName("0x2a19"), "Battery Level");
  EXPECT_EQ(resolveServiceName("0xffff"), nullptr);
  EXPECT_EQ(resolveCharName("0xffff"), nullptr);
}

TEST(BleFormat, PropertiesToString) {
  EXPECT_EQ(propertiesToString(0x02), "R");
  EXPECT_EQ(propertiesToString(0x08), "W");
  EXPECT_EQ(propertiesToString(0x04), "W");  // write-without-response also reads as W
  EXPECT_EQ(propertiesToString(0x10), "N");
  EXPECT_EQ(propertiesToString(0x02 | 0x08 | 0x10), "RWN");
  EXPECT_EQ(propertiesToString(0x00), "");
}

TEST(BleFormat, BytesToHexSpacing) {
  const uint8_t data[] = {0x00, 0xAB, 0xFF};
  EXPECT_EQ(bytesToHex(data, 3), "00 AB FF");
  EXPECT_EQ(bytesToHex(data, 0), "");
}

TEST(BleFormat, BytesToHexTruncatesPastPreview) {
  uint8_t data[kReadPreviewBytes + 4];
  for (int i = 0; i < kReadPreviewBytes + 4; i++) data[i] = static_cast<uint8_t>(i);
  const std::string hex = bytesToHex(data, kReadPreviewBytes + 4);
  EXPECT_NE(hex.find("..."), std::string::npos);
  // kReadPreviewBytes 2-char bytes + (kReadPreviewBytes-1) separators + "...".
  EXPECT_EQ(hex.size(), static_cast<size_t>(kReadPreviewBytes * 3 - 1 + 3));
}

TEST(BleFormat, AsciiSafeAcceptsPrintable) {
  const uint8_t data[] = {'O', 'K', '!'};
  EXPECT_EQ(bytesToAsciiSafe(data, 3), "OK!");
}

TEST(BleFormat, AsciiSafeRejectsNonPrintable) {
  const uint8_t data[] = {'O', 0x00, 'K'};
  EXPECT_EQ(bytesToAsciiSafe(data, 3), "");
  const uint8_t high[] = {0xFF};
  EXPECT_EQ(bytesToAsciiSafe(high, 1), "");
}
