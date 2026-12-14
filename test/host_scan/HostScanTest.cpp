#include <gtest/gtest.h>

#include "activities/apps/recon/HostScan.h"

namespace {
using recon::hostscan::hostCountForLastOctetMask;
using recon::hostscan::hostLastOctet;
using recon::hostscan::ipToString;
}  // namespace

TEST(HostScan, FormatsIp) { EXPECT_EQ(ipToString(192, 168, 1, 10), "192.168.1.10"); }

TEST(HostScan, HostCountFromLastOctetMask) {
  EXPECT_EQ(hostCountForLastOctetMask(0x00), 254);  // /24
  EXPECT_EQ(hostCountForLastOctetMask(0x80), 126);  // /25
  EXPECT_EQ(hostCountForLastOctetMask(0xFF), 0);    // nothing to sweep
}

TEST(HostScan, HostLastOctetCombinesNetworkBaseAndIndex) {
  EXPECT_EQ(hostLastOctet(50, 0x00, 42), 42);   // /24: network base 0 + 42
  EXPECT_EQ(hostLastOctet(200, 0x80, 5), 133);  // /25 upper half: base 128 + 5
}
