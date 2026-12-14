#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "activities/apps/recon/BleProximity.h"

namespace {
recon::ble::ProximityDevice device(std::string mac, const int rssi, const unsigned long lastSeen) {
  return {mac, mac, rssi, lastSeen, true};
}
}  // namespace

TEST(BleProximity, SortsStrongestSignalFirst) {
  std::vector<recon::ble::ProximityDevice> devices = {device("weak", -88, 100), device("strong", -32, 100),
                                                      device("middle", -57, 100)};
  EXPECT_EQ(recon::ble::sortAndPruneProximityDevices(devices, 100, ""), -1);
  ASSERT_EQ(devices.size(), 3);
  EXPECT_EQ(devices[0].mac, "strong");
  EXPECT_EQ(devices[1].mac, "middle");
  EXPECT_EQ(devices[2].mac, "weak");
}

TEST(BleProximity, RetainsAtStaleBoundaryAndPrunesPastIt) {
  std::vector<recon::ble::ProximityDevice> devices = {device("boundary", -60, 100), device("stale", -45, 99)};
  EXPECT_EQ(recon::ble::sortAndPruneProximityDevices(devices, 100 + recon::ble::PROXIMITY_STALE_TIMEOUT_MS, "boundary"),
            0);
  ASSERT_EQ(devices.size(), 1);
  EXPECT_EQ(devices[0].mac, "boundary");

  devices.push_back(device("expired", -40, 99));
  recon::ble::sortAndPruneProximityDevices(devices, 101 + recon::ble::PROXIMITY_STALE_TIMEOUT_MS, "");
  EXPECT_TRUE(devices.empty());
}

TEST(BleProximity, RestoresCursorByMacAfterSort) {
  std::vector<recon::ble::ProximityDevice> devices = {device("selected", -80, 100), device("strongest", -30, 100),
                                                      device("other", -55, 100)};
  const int selectedIndex = recon::ble::sortAndPruneProximityDevices(devices, 100, "selected");
  ASSERT_EQ(selectedIndex, 2);
  EXPECT_EQ(devices[selectedIndex].mac, "selected");
}
