#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include "activities/apps/recon/ProbeFrame.h"

using recon::parseProbeRequest;
using recon::ProbeRequest;

namespace {
// Build a probe-request frame with optional HT Control and SSID fields.
std::vector<uint8_t> makeProbe(const uint8_t srcMac[6], const char* ssid, bool includeSsidTag = true,
                               bool order = false) {
  std::vector<uint8_t> f(order ? 28 : 24, 0);
  f[0] = 0x40;  // type 0 / subtype 4 = probe request
  if (order) {
    f[1] = 0x80;
    f[24] = 0xFF;  // HT Control bytes must not be parsed as an element
    f[25] = 0x02;
  }
  memcpy(f.data() + 10, srcMac, 6);
  if (includeSsidTag) {
    const uint8_t n = static_cast<uint8_t>(strlen(ssid));
    f.push_back(0);  // tag: SSID
    f.push_back(n);  // length
    for (uint8_t i = 0; i < n; i++) f.push_back(static_cast<uint8_t>(ssid[i]));
  }
  return f;
}

const uint8_t kMac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02};
}  // namespace

TEST(ProbeFrame, ParsesMacAndSsid) {
  const auto f = makeProbe(kMac, "HomeWiFi");
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
  EXPECT_EQ(0, memcmp(out.srcMac, kMac, 6));
  EXPECT_STREQ(out.ssid, "HomeWiFi");
}

TEST(ProbeFrame, WildcardProbeHasEmptySsid) {
  const auto f = makeProbe(kMac, "");  // tag present, length 0
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
  EXPECT_EQ(0, memcmp(out.srcMac, kMac, 6));
  EXPECT_STREQ(out.ssid, "");
}

TEST(ProbeFrame, MaxLengthSsid) {
  const char* ssid32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";  // exactly 32
  const auto f = makeProbe(kMac, ssid32);
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
  EXPECT_STREQ(out.ssid, ssid32);
}

TEST(ProbeFrame, RejectsNonProbeRequest) {
  auto f = makeProbe(kMac, "x");
  f[0] = 0x80;  // beacon (subtype 8), not a probe request
  ProbeRequest out;
  EXPECT_FALSE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
}

TEST(ProbeFrame, RejectsTooShort) {
  const auto f = makeProbe(kMac, "x");
  ProbeRequest out;
  EXPECT_FALSE(parseProbeRequest(f.data(), 23, out));  // below the 24-byte header
}

TEST(ProbeFrame, SsidLengthBeyondFrameIsIgnored) {
  auto f = makeProbe(kMac, "Hi");  // real SSID "Hi" (len 2)
  f[25] = 30;                      // claim 30 bytes though only 2 follow
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
  EXPECT_STREQ(out.ssid, "");  // out-of-bounds claim -> no SSID, no over-read
}

TEST(ProbeFrame, NonSsidFirstTagYieldsEmpty) {
  auto f = makeProbe(kMac, "x");
  f[24] = 1;  // first tag is Supported Rates (1), not SSID (0)
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
  EXPECT_STREQ(out.ssid, "");
}

TEST(ProbeFrame, OversizeTagLenYieldsEmpty) {
  const char* ssid33 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456";  // 33 bytes -> tagLen 33 > 32
  const auto f = makeProbe(kMac, ssid33);
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
  EXPECT_EQ(0, memcmp(out.srcMac, kMac, 6));
  EXPECT_STREQ(out.ssid, "");
}

TEST(ProbeFrame, HeaderOnlyNoElement) {
  const auto f = makeProbe(kMac, "", /*includeSsidTag=*/false);  // exactly 24 bytes
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), 24, out));  // valid header, no SSID element
  EXPECT_EQ(0, memcmp(out.srcMac, kMac, 6));
  EXPECT_STREQ(out.ssid, "");
}

TEST(ProbeFrame, TruncatedBeforeSsidLength) {
  const auto f = makeProbe(kMac, "Hi");  // has the element, but...
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), 25, out));  // len 25: tag byte present, length byte not
  EXPECT_STREQ(out.ssid, "");                         // len<26 guard -> no read of frame[25]
}

TEST(ProbeFrame, OrderBitSkipsHtControlBeforeSsid) {
  const auto f = makeProbe(kMac, "HTC-WiFi", true, true);
  ProbeRequest out;
  ASSERT_TRUE(parseProbeRequest(f.data(), static_cast<uint16_t>(f.size()), out));
  EXPECT_EQ(0, memcmp(out.srcMac, kMac, 6));
  EXPECT_STREQ(out.ssid, "HTC-WiFi");
}
