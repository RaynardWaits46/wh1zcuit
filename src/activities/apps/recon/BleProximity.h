#pragma once

#include <algorithm>
#include <string>
#include <vector>

namespace recon::ble {

inline constexpr unsigned long PROXIMITY_STALE_TIMEOUT_MS = 15000;

struct ProximityDevice {
  std::string name;
  std::string mac;
  int rssi = 0;
  unsigned long lastSeen = 0;
  bool active = false;
};

inline int sortAndPruneProximityDevices(std::vector<ProximityDevice>& devices, const unsigned long now,
                                        const std::string& selectedMac) {
  devices.erase(std::remove_if(devices.begin(), devices.end(),
                               [now](const ProximityDevice& device) {
                                 return now - device.lastSeen > PROXIMITY_STALE_TIMEOUT_MS;
                               }),
                devices.end());
  std::sort(devices.begin(), devices.end(),
            [](const ProximityDevice& left, const ProximityDevice& right) { return left.rssi > right.rssi; });

  const auto selected = std::find_if(devices.begin(), devices.end(), [&selectedMac](const ProximityDevice& device) {
    return device.mac == selectedMac;
  });
  return selected == devices.end() ? -1 : static_cast<int>(selected - devices.begin());
}

}  // namespace recon::ble
