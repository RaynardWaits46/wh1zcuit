#pragma once

#include <esp_wifi.h>

#include <cstddef>
#include <cstdint>

namespace HalWifi {

// The caller must own the radio exclusively; driver status passes through unchanged.
esp_err_t setPromiscuous(bool enabled);
esp_err_t transmitRawFrameAtChannel(wifi_interface_t interface, uint8_t channel, const uint8_t* frame, size_t length,
                                    bool useSystemSequence);

}  // namespace HalWifi
