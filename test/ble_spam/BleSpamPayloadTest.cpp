#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>

#include "BleSpamPayload.h"

namespace {
uint32_t fixedRandom() { return 0x12345678; }

bool hasValidFields(const ble_spam::Advertisement& advertisement) {
  size_t offset = 0;
  while (offset < advertisement.size) {
    const size_t fieldSize = advertisement.bytes[offset] + 1;
    if (fieldSize < 2 || offset + fieldSize > advertisement.size) return false;
    offset += fieldSize;
  }
  return offset == advertisement.size;
}
}  // namespace

TEST(BleSpamPayloadTest, CyclesAcrossFourFormats) {
  for (uint32_t i = 0; i < 12; ++i) {
    EXPECT_EQ(ble_spam::nextType(i), static_cast<ble_spam::Type>(i % 4));
  }
}

TEST(BleSpamPayloadTest, StaticAddressHasRandomStaticBitsAndMixedValue) {
  const auto address = ble_spam::makeStaticAddress(0, 0xFFFFFFFF);
  EXPECT_EQ(address[0], 0x01);
  EXPECT_EQ(address[1], 0x00);
  EXPECT_EQ(address[4], 0xFF);
  EXPECT_EQ(address[5], 0xFF);
}

TEST(BleSpamPayloadTest, AppleActionsUseMarauderActionFormat) {
  const auto advertisement = ble_spam::makeAdvertisement(ble_spam::Type::AppleActions, fixedRandom);
  EXPECT_EQ(advertisement.size, 11);
  EXPECT_TRUE(hasValidFields(advertisement));
  EXPECT_EQ(advertisement.bytes[1], 0xFF);
  EXPECT_EQ(advertisement.bytes[2], 0x4C);
  EXPECT_EQ(advertisement.bytes[3], 0x00);
  EXPECT_EQ(advertisement.bytes[4], 0x0F);
  EXPECT_EQ(advertisement.bytes[5], 0x05);
  EXPECT_EQ(advertisement.bytes[6], 0xC0);
}

TEST(BleSpamPayloadTest, AppleActionsIncludeDeviceFormat) {
  const auto advertisement = ble_spam::makeAdvertisement(ble_spam::Type::AppleActions, [] { return 0u; });
  EXPECT_EQ(advertisement.size, 21);
  EXPECT_TRUE(hasValidFields(advertisement));
  EXPECT_EQ(advertisement.bytes[4], 0x07);
  EXPECT_EQ(advertisement.bytes[5], 0x0F);
  EXPECT_EQ(advertisement.bytes[6], 0x00);
}

TEST(BleSpamPayloadTest, AndroidPayloadEncodesFastPairServiceData) {
  const auto advertisement = ble_spam::makeAdvertisement(ble_spam::Type::Android, [] { return 0u; });
  EXPECT_EQ(advertisement.size, 7);
  EXPECT_TRUE(hasValidFields(advertisement));
  EXPECT_EQ(advertisement.bytes[1], 0x16);
  EXPECT_EQ(advertisement.bytes[2], 0x2C);
  EXPECT_EQ(advertisement.bytes[3], 0xFE);
  EXPECT_EQ(advertisement.bytes[4], 0x00);
  EXPECT_EQ(advertisement.bytes[5], 0x01);
  EXPECT_EQ(advertisement.bytes[6], 0xF0);
}

TEST(BleSpamPayloadTest, WindowsPayloadFitsFlagsManufacturerAndName) {
  const auto advertisement = ble_spam::makeAdvertisement(ble_spam::Type::Windows, fixedRandom);
  EXPECT_EQ(advertisement.size, 28);
  EXPECT_TRUE(hasValidFields(advertisement));
  EXPECT_EQ(advertisement.bytes[2], 0x06);
  EXPECT_EQ(advertisement.bytes[4], 0xFF);
  EXPECT_EQ(advertisement.bytes[5], 0x06);
  EXPECT_EQ(advertisement.bytes[7], 0x03);
  EXPECT_EQ(advertisement.bytes[16], 0x09);
  EXPECT_EQ(advertisement.bytes[24], '5');
  EXPECT_EQ(advertisement.bytes[25], '6');
  EXPECT_EQ(advertisement.bytes[26], '7');
  EXPECT_EQ(advertisement.bytes[27], '8');
}

TEST(BleSpamPayloadTest, SamsungPayloadEncodesCompanyAndModel) {
  const auto advertisement = ble_spam::makeAdvertisement(ble_spam::Type::Samsung, fixedRandom);
  EXPECT_EQ(advertisement.size, 17);
  EXPECT_TRUE(hasValidFields(advertisement));
  EXPECT_EQ(advertisement.bytes[1], 0xFF);
  EXPECT_EQ(advertisement.bytes[2], 0x75);
  EXPECT_EQ(advertisement.bytes[3], 0x00);
  EXPECT_EQ(advertisement.bytes[4], 0x01);
  EXPECT_EQ(advertisement.bytes[5], 0x78);
}
