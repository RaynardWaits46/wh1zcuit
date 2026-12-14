#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <vector>

#include "activities/apps/recon/DeviceFingerprint.h"

using recon::Confidence;
using recon::DeviceRecord;
using recon::Fingerprint;
using recon::fingerprintProbeRequest;
using recon::recordSighting;

namespace {
const uint8_t kGlobalMac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
const uint8_t kRandomMac[6] = {0xDA, 0x11, 0x22, 0x33, 0x44, 0x55};  // locally administered

// Probe-request header (A2 = mac; with `order`, the Order bit plus a 4-byte HT
// Control field), elements appended with add().
struct ProbeBuilder {
  std::vector<uint8_t> f;

  explicit ProbeBuilder(const uint8_t mac[6], const bool order = false) : f(order ? 28 : 24, 0) {
    f[0] = 0x40;
    if (order) {
      f[1] = 0x80;
      f[24] = 0xFF;  // HT Control bytes that must not parse as an element
      f[25] = 0x02;
    }
    memcpy(f.data() + 10, mac, 6);
  }

  ProbeBuilder& add(const uint8_t id, std::initializer_list<uint8_t> body) {
    f.push_back(id);
    f.push_back(static_cast<uint8_t>(body.size()));
    f.insert(f.end(), body);
    return *this;
  }

  ProbeBuilder& ssid(const char* s) {
    f.push_back(0);
    f.push_back(static_cast<uint8_t>(strlen(s)));
    for (const char* p = s; *p; p++) f.push_back(static_cast<uint8_t>(*p));
    return *this;
  }

  ProbeBuilder& rates() { return add(1, {0x02, 0x04, 0x0B, 0x16, 0x0C, 0x12, 0x18, 0x24}); }
  ProbeBuilder& channel(const uint8_t ch) { return add(3, {ch}); }
  ProbeBuilder& ht(const uint8_t capLow = 0x2D, const uint8_t capHigh = 0x01) {
    return add(45, {capLow, capHigh, 0x17, 0xFF});
  }

  Fingerprint run() const {
    Fingerprint fp{};
    EXPECT_TRUE(fingerprintProbeRequest(f.data(), static_cast<uint16_t>(f.size()), fp));
    return fp;
  }
};

Fingerprint withMac(const uint8_t lastOctet, const uint32_t signature, const Confidence confidence = Confidence::Low) {
  Fingerprint fp{};
  memcpy(fp.srcMac, kGlobalMac, 6);
  fp.srcMac[5] = lastOctet;
  fp.signature = signature;
  fp.confidence = confidence;
  return fp;
}

bool contains(const std::vector<DeviceRecord>& devices, const uint8_t lastOctet) {
  return std::any_of(devices.begin(), devices.end(),
                     [lastOctet](const DeviceRecord& d) { return d.fp.srcMac[5] == lastOctet; });
}
}  // namespace

// ---- Frame checks ----

TEST(DeviceFingerprint, RejectsShortAndNonProbeFrames) {
  Fingerprint fp{};
  ProbeBuilder b(kGlobalMac);
  EXPECT_FALSE(fingerprintProbeRequest(b.f.data(), 23, fp));
  b.f[0] = 0x80;  // beacon
  EXPECT_FALSE(fingerprintProbeRequest(b.f.data(), static_cast<uint16_t>(b.f.size()), fp));
}

TEST(DeviceFingerprint, CopiesSourceMac) {
  const auto fp = ProbeBuilder(kRandomMac).ssid("").run();
  EXPECT_EQ(0, memcmp(fp.srcMac, kRandomMac, 6));
  EXPECT_TRUE(fp.randomizedMac);
}

// ---- Guess rules ----

TEST(DeviceFingerprint, AppleVendorElementIsHighConfidence) {
  const auto fp = ProbeBuilder(kRandomMac).ssid("").rates().ht().add(221, {0x00, 0x17, 0xF2, 0x0A, 0x00}).run();
  EXPECT_STREQ(fp.guess, "Apple");
  EXPECT_EQ(fp.confidence, Confidence::High);
}

TEST(DeviceFingerprint, SamsungVendorElementIsLowConfidence) {
  const auto fp = ProbeBuilder(kRandomMac).ssid("").rates().ht().add(221, {0x00, 0x00, 0xF0, 0x01}).run();
  EXPECT_STREQ(fp.guess, "Samsung");
  EXPECT_EQ(fp.confidence, Confidence::Low);
}

TEST(DeviceFingerprint, WifiDirectElementIsLowConfidence) {
  const auto fp = ProbeBuilder(kGlobalMac).ssid("").rates().ht().add(221, {0x50, 0x6F, 0x9A, 0x09, 0x02}).run();
  EXPECT_STREQ(fp.guess, "Wi-Fi Direct device");
  EXPECT_EQ(fp.confidence, Confidence::Low);
}

TEST(DeviceFingerprint, OtherWifiAllianceTypeIsNotWifiDirect) {
  const auto fp = ProbeBuilder(kGlobalMac).ssid("").rates().ht().add(221, {0x50, 0x6F, 0x9A, 0x10, 0x00}).run();
  EXPECT_STREQ(fp.guess, "Unknown");
}

TEST(DeviceFingerprint, AppleOutranksSamsung) {
  const auto fp =
      ProbeBuilder(kGlobalMac).rates().ht().add(221, {0x00, 0x00, 0xF0, 0x01}).add(221, {0x00, 0x17, 0xF2, 0x0A}).run();
  EXPECT_STREQ(fp.guess, "Apple");
}

TEST(DeviceFingerprint, AppleOutranksWifiDirect) {
  const auto fp =
      ProbeBuilder(kGlobalMac).rates().ht().add(221, {0x50, 0x6F, 0x9A, 0x09}).add(221, {0x00, 0x17, 0xF2, 0x0A}).run();
  EXPECT_STREQ(fp.guess, "Apple");
}

TEST(DeviceFingerprint, SamsungOutranksWifiDirect) {
  const auto fp =
      ProbeBuilder(kGlobalMac).rates().ht().add(221, {0x50, 0x6F, 0x9A, 0x09}).add(221, {0x00, 0x00, 0xF0, 0x01}).run();
  EXPECT_STREQ(fp.guess, "Samsung");
}

TEST(DeviceFingerprint, NoHtIsLegacyLowConfidence) {
  const auto fp = ProbeBuilder(kGlobalMac).ssid("").rates().run();
  EXPECT_STREQ(fp.guess, "Legacy (no 802.11n)");
  EXPECT_EQ(fp.confidence, Confidence::Low);
  EXPECT_FALSE(fp.ht);
}

TEST(DeviceFingerprint, NoHtOutranksRandomizedMac) {
  const auto fp = ProbeBuilder(kRandomMac).ssid("").rates().run();
  EXPECT_STREQ(fp.guess, "Legacy (no 802.11n)");
}

TEST(DeviceFingerprint, RandomizedMacAloneIsUnknown) {
  const auto fp = ProbeBuilder(kRandomMac).ssid("").rates().ht().run();
  EXPECT_STREQ(fp.guess, "Unknown (randomized MAC)");
  EXPECT_EQ(fp.confidence, Confidence::Low);
}

TEST(DeviceFingerprint, GlobalMacWithoutSignalIsUnknown) {
  const auto fp = ProbeBuilder(kGlobalMac).ssid("").rates().ht().run();
  EXPECT_FALSE(fp.randomizedMac);
  EXPECT_STREQ(fp.guess, "Unknown");
}

TEST(DeviceFingerprint, HeaderOnlyProbeIsLegacy) {
  const auto fp = ProbeBuilder(kGlobalMac).run();
  EXPECT_STREQ(fp.guess, "Legacy (no 802.11n)");
}

// ---- Capabilities ----

TEST(DeviceFingerprint, DetectsVhtAndHeCapabilities) {
  const auto fp =
      ProbeBuilder(kGlobalMac).rates().ht().add(191, {0x32, 0x00, 0x80, 0x03, 0xFA, 0xFF}).add(255, {35, 0x01}).run();
  EXPECT_TRUE(fp.ht);
  EXPECT_TRUE(fp.vht);
  EXPECT_TRUE(fp.he);
}

TEST(DeviceFingerprint, OtherExtensionElementIsNotHe) {
  const auto fp = ProbeBuilder(kGlobalMac).rates().ht().add(255, {36, 0x00}).run();
  EXPECT_FALSE(fp.he);
}

TEST(DeviceFingerprint, ShortCapabilityElementsSetFlagsWithoutReadingBody) {
  const auto fp = ProbeBuilder(kGlobalMac).rates().add(45, {0x2D}).add(191, {0x32, 0x00, 0x80}).add(255, {}).run();
  EXPECT_TRUE(fp.ht);
  EXPECT_TRUE(fp.vht);
  EXPECT_FALSE(fp.he);
}

// ---- Element walk bounds ----

TEST(DeviceFingerprint, OverrunningElementStopsTheWalk) {
  ProbeBuilder b(kGlobalMac);
  b.ssid("").rates().ht();
  b.f.insert(b.f.end(), {221, 10, 0x00, 0x17, 0xF2});  // claims 10 bytes, has 3
  const auto fp = b.run();
  EXPECT_STREQ(fp.guess, "Unknown");
  EXPECT_TRUE(fp.ht);
}

TEST(DeviceFingerprint, TrailingLoneByteIsIgnored) {
  ProbeBuilder b(kGlobalMac);
  b.ssid("").rates().ht();
  const auto clean = b.run();
  b.f.push_back(221);
  const auto trailing = b.run();
  EXPECT_EQ(clean.signature, trailing.signature);
}

TEST(DeviceFingerprint, ShortVendorElementIsIgnored) {
  const auto fp = ProbeBuilder(kGlobalMac).ssid("").rates().ht().add(221, {0x00, 0x17, 0xF2}).run();
  EXPECT_STREQ(fp.guess, "Unknown");
}

TEST(DeviceFingerprint, OrderBitSkipsHtControlField) {
  const auto plain = ProbeBuilder(kGlobalMac).ssid("").rates().ht().add(221, {0x00, 0x17, 0xF2, 0x0A}).run();
  const auto order = ProbeBuilder(kGlobalMac, true).ssid("").rates().ht().add(221, {0x00, 0x17, 0xF2, 0x0A}).run();
  EXPECT_STREQ(order.guess, "Apple");
  EXPECT_EQ(plain.signature, order.signature);
}

TEST(DeviceFingerprint, OrderBitOnHeaderOnlyFrameIsSafe) {
  ProbeBuilder b(kGlobalMac, true);
  Fingerprint fp{};
  EXPECT_TRUE(fingerprintProbeRequest(b.f.data(), 26, fp));  // shorter than header + HT Control
  EXPECT_FALSE(fp.ht);
}

// ---- Signature ----

TEST(DeviceFingerprint, SignatureIgnoresMacSsidAndChannel) {
  const auto a = ProbeBuilder(kGlobalMac).ssid("").rates().channel(1).ht().run();
  const auto b = ProbeBuilder(kRandomMac).ssid("HomeWiFi").rates().channel(11).ht().run();
  EXPECT_EQ(a.signature, b.signature);
}

TEST(DeviceFingerprint, SignatureTracksElementOrderAndCapabilities) {
  const auto base = ProbeBuilder(kGlobalMac).ssid("").rates().ht().run();
  const auto reordered = ProbeBuilder(kGlobalMac).ssid("").ht().rates().run();
  const auto otherCaps = ProbeBuilder(kGlobalMac).ssid("").rates().ht(0x6F).run();
  const auto otherCapsHigh = ProbeBuilder(kGlobalMac).ssid("").rates().ht(0x2D, 0x09).run();
  EXPECT_NE(base.signature, reordered.signature);
  EXPECT_NE(base.signature, otherCaps.signature);
  EXPECT_NE(base.signature, otherCapsHigh.signature);
}

TEST(DeviceFingerprint, SignatureIgnoresSmPowerSaveBits) {
  const auto smpsStatic = ProbeBuilder(kGlobalMac).ssid("").rates().ht(0x2D).run();   // bits 2-3 = 11
  const auto smpsDynamic = ProbeBuilder(kGlobalMac).ssid("").rates().ht(0x25).run();  // bits 2-3 = 01
  const auto smpsOff = ProbeBuilder(kGlobalMac).ssid("").rates().ht(0x21).run();      // bits 2-3 = 00
  EXPECT_EQ(smpsStatic.signature, smpsDynamic.signature);
  EXPECT_EQ(smpsStatic.signature, smpsOff.signature);
}

TEST(DeviceFingerprint, SignatureTracksExtendedRates) {
  const auto a = ProbeBuilder(kGlobalMac).rates().add(50, {0x30, 0x48, 0x60, 0x6C}).ht().run();
  const auto b = ProbeBuilder(kGlobalMac).rates().add(50, {0x30, 0x48, 0x60}).ht().run();
  EXPECT_NE(a.signature, b.signature);
}

TEST(DeviceFingerprint, SignatureTracksVendorOuiAndType) {
  const auto base = ProbeBuilder(kGlobalMac).rates().ht().add(221, {0x00, 0x50, 0xF2, 0x02}).run();
  const auto otherOui = ProbeBuilder(kGlobalMac).rates().ht().add(221, {0x00, 0x10, 0x18, 0x02}).run();
  const auto otherType = ProbeBuilder(kGlobalMac).rates().ht().add(221, {0x00, 0x50, 0xF2, 0x04}).run();
  EXPECT_NE(base.signature, otherOui.signature);
  EXPECT_NE(base.signature, otherType.signature);
}

TEST(DeviceFingerprint, ConfidenceLabels) {
  EXPECT_STREQ(recon::confidenceLabel(Confidence::Low), "low");
  EXPECT_STREQ(recon::confidenceLabel(Confidence::Medium), "medium");
  EXPECT_STREQ(recon::confidenceLabel(Confidence::High), "high");
}

// ---- Per-MAC aggregation ----

TEST(DeviceSightings, EqualConfidenceKeepsFirstFingerprint) {
  std::vector<DeviceRecord> devices;
  recordSighting(devices, 10, withMac(1, 0xAAAA), -60, 100);
  recordSighting(devices, 10, withMac(1, 0xBBBB), -50, 200);
  ASSERT_EQ(devices.size(), 1u);
  EXPECT_EQ(devices[0].fp.signature, 0xAAAAu);
  EXPECT_EQ(devices[0].count, 2u);
  EXPECT_EQ(devices[0].rssi, -50);
  EXPECT_EQ(devices[0].lastSeen, 200ul);
}

TEST(DeviceSightings, StrongerFingerprintReplacesAndSticks) {
  std::vector<DeviceRecord> devices;
  recordSighting(devices, 10, withMac(1, 0xAAAA, Confidence::Low), -60, 100);
  recordSighting(devices, 10, withMac(1, 0xBBBB, Confidence::High), -60, 200);
  recordSighting(devices, 10, withMac(1, 0xCCCC, Confidence::Low), -60, 300);
  ASSERT_EQ(devices.size(), 1u);
  EXPECT_EQ(devices[0].fp.signature, 0xBBBBu);
  EXPECT_EQ(devices[0].fp.confidence, Confidence::High);
  EXPECT_EQ(devices[0].count, 3u);
}

TEST(DeviceSightings, EvictsOldestWhenFull) {
  std::vector<DeviceRecord> devices;
  recordSighting(devices, 3, withMac(1, 1), -60, 10);
  recordSighting(devices, 3, withMac(2, 2), -60, 20);
  recordSighting(devices, 3, withMac(3, 3), -60, 30);
  recordSighting(devices, 3, withMac(1, 1), -60, 40);  // device 1 is now the newest
  recordSighting(devices, 3, withMac(4, 4), -60, 50);
  ASSERT_EQ(devices.size(), 3u);
  EXPECT_FALSE(contains(devices, 2));
  EXPECT_TRUE(contains(devices, 1));
  EXPECT_TRUE(contains(devices, 3));
  EXPECT_TRUE(contains(devices, 4));
  const auto newcomer =
      std::find_if(devices.begin(), devices.end(), [](const DeviceRecord& d) { return d.fp.srcMac[5] == 4; });
  EXPECT_EQ(newcomer->count, 1u);
  EXPECT_EQ(newcomer->lastSeen, 50ul);
}

TEST(DeviceSightings, KnownMacWhenFullUpdatesWithoutEvicting) {
  std::vector<DeviceRecord> devices;
  recordSighting(devices, 2, withMac(1, 1), -60, 10);
  recordSighting(devices, 2, withMac(2, 2), -60, 20);
  recordSighting(devices, 2, withMac(1, 1), -60, 30);
  ASSERT_EQ(devices.size(), 2u);
  EXPECT_TRUE(contains(devices, 1));
  EXPECT_TRUE(contains(devices, 2));
}
