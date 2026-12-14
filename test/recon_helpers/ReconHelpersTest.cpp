#include <gtest/gtest.h>

#include <cstdint>

#include "activities/apps/recon/PendingBuffer.h"
#include "activities/apps/recon/ReconHelpers.h"

namespace recon {
namespace {
uint8_t lastSetChannel = 0;
int setChannelCalls = 0;
}  // namespace

void setPromiscuousChannel(const uint8_t channel) {
  lastSetChannel = channel;
  setChannelCalls++;
}
}  // namespace recon

TEST(ReconHelpers, FormatsMacAddress) {
  const uint8_t mac[] = {0x00, 0x01, 0x0A, 0x10, 0xAB, 0xFF};
  char output[18];
  recon::macToString(mac, output, sizeof(output));
  EXPECT_STREQ(output, "00:01:0A:10:AB:FF");
}

TEST(ReconHelpers, HopsAndWrapsChannel) {
  uint8_t channel = 12;
  recon::setChannelCalls = 0;
  recon::hopToNextChannel(channel);
  EXPECT_EQ(channel, 13);
  EXPECT_EQ(recon::lastSetChannel, 13);
  recon::hopToNextChannel(channel);
  EXPECT_EQ(channel, 1);
  EXPECT_EQ(recon::lastSetChannel, 1);
  EXPECT_EQ(recon::setChannelCalls, 2);
}

TEST(PendingBuffer, DropsWhenFullAndDrainsInOrder) {
  recon::PendingBuffer<int, 2> pending;
  EXPECT_TRUE(pending.push([](int& record) { record = 11; }));
  EXPECT_TRUE(pending.push([](int& record) { record = 22; }));
  bool filled = false;
  EXPECT_FALSE(pending.push([&](int&) { filled = true; }));
  EXPECT_FALSE(filled);

  int batch[2];
  EXPECT_EQ(pending.drain(batch), 2);
  EXPECT_EQ(batch[0], 11);
  EXPECT_EQ(batch[1], 22);
  EXPECT_EQ(pending.drain(batch), 0);
}

TEST(PendingBuffer, ResetClearsPendingRecords) {
  recon::PendingBuffer<int, 2> pending;
  EXPECT_TRUE(pending.push([](int& record) { record = 7; }));
  pending.reset();
  int batch[2];
  EXPECT_EQ(pending.drain(batch), 0);
}
