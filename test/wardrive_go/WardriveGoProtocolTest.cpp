#include <gtest/gtest.h>

#include <array>
#include <string_view>

#include "activities/apps/recon/WardriveGoProtocol.h"

TEST(WardriveGoProtocol, CommandFrameRoundTrips) {
  std::array<uint8_t, wardrive_go::MAX_FRAME_SIZE> frame{};
  const size_t size = wardrive_go::encodeFrame(frame.data(), frame.size(), wardrive_go::FRAME_COMMAND, 0x12345678,
                                               "wdstream start -wifi");
  wardrive_go::CommandView command{};
  ASSERT_TRUE(wardrive_go::decodeCommand(frame.data(), size, command));
  EXPECT_TRUE(command.framed);
  EXPECT_EQ(command.id, 0x12345678u);
  EXPECT_EQ(command.text, "wdstream start -wifi");
  frame[10] = 255;
  EXPECT_FALSE(wardrive_go::decodeCommand(frame.data(), size, command));
}

TEST(WardriveGoProtocol, EncodesHiddenAndUtf8SsidBytes) {
  char line[wardrive_go::MAX_FRAME_SIZE]{};
  const size_t size = wardrive_go::formatAp(line, sizeof(line), 42, "AA:BB:CC:DD:EE:FF", "A\xC3\xA9", -55, 6, "WPA2");
  ASSERT_GT(size, 0u);
  EXPECT_EQ(std::string_view(line, size),
            "WD:AP ts=42 bssid=AA:BB:CC:DD:EE:FF ssid_hex=41c3a9 rssi=-55 ch=6 auth=WPA2 hidden=0\n");
  wardrive_go::formatAp(line, sizeof(line), 43, "AA:BB:CC:DD:EE:FF", "", -500, 1, "OPEN");
  EXPECT_NE(std::string_view(line).find("ssid_hex= rssi=-128 ch=1 auth=OPEN hidden=1"), std::string_view::npos);
}

TEST(WardriveGoProtocol, EncodesBluetoothRecord) {
  char line[wardrive_go::MAX_FRAME_SIZE]{};
  const size_t size =
      wardrive_go::formatBt(line, sizeof(line), 123, "AA:BB:CC:DD:EE:FF", false, -62, "Test", 0x004C, true);
  ASSERT_GT(size, 0u);
  EXPECT_EQ(std::string_view(line, size),
            "WD:BT ts=123 mac=AA:BB:CC:DD:EE:FF type=random rssi=-62 name_hex=54657374 mfg=004C conn=1\n");
  wardrive_go::formatBt(line, sizeof(line), 124, "00:11:22:33:44:55", true, -300, "", -1, false);
  EXPECT_NE(std::string_view(line).find("type=public rssi=-128 name_hex= mfg= conn=0"), std::string_view::npos);
}
