#include "HalWifi.h"

#include <Logging.h>

namespace HalWifi {

esp_err_t setPromiscuous(const bool enabled) {
  const esp_err_t err = esp_wifi_set_promiscuous(enabled);
  if (err != ESP_OK) LOG_ERR("WIFI", "Failed to %s promiscuous mode: %d", enabled ? "enable" : "disable", err);
  return err;
}

esp_err_t transmitRawFrameAtChannel(const wifi_interface_t interface, const uint8_t channel, const uint8_t* frame,
                                    const size_t length, const bool useSystemSequence) {
  if (frame == nullptr || length < 24 || length > 1500) return ESP_ERR_INVALID_ARG;

  const esp_err_t channelErr = esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
  if (channelErr != ESP_OK) return channelErr;
  return esp_wifi_80211_tx(interface, frame, static_cast<int>(length), useSystemSequence);
}

}  // namespace HalWifi
