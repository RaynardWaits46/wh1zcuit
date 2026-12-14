#include "ReconPromiscuous.h"

#include <WiFi.h>
#include <esp_wifi.h>

#include <atomic>

namespace recon {

namespace {
// Written on the main task, read on the WiFi task that delivers the callback.
std::atomic<PromiscuousConsumer*> g_activeConsumer{nullptr};

// esp_wifi promiscuous RX callback has a fixed signature; buf cannot be const.
// cppcheck-suppress constParameterCallback
void rxCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  PromiscuousConsumer* consumer = g_activeConsumer.load(std::memory_order_acquire);
  if (!consumer || !buf || !acceptsFrame(consumer->frameFilter, type == WIFI_PKT_MGMT)) return;
  const auto* pkt = static_cast<const wifi_promiscuous_pkt_t*>(buf);
  consumer->onFrame(pkt->payload, pkt->rx_ctrl.sig_len, pkt->rx_ctrl.rssi);
}
}  // namespace

void startPromiscuous(PromiscuousConsumer* consumer, uint8_t channel) {
  g_activeConsumer.store(consumer, std::memory_order_release);  // set routing before the callback is armed
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(rxCallback);
  esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
}

void stopPromiscuous() {
  // Clear the callback before releasing the routing pointer so no frame routes
  // to a consumer that is shutting down.
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(nullptr);
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  g_activeConsumer.store(nullptr, std::memory_order_release);
}

void stopPromiscuousIfActive(const PromiscuousConsumer* consumer) {
  if (g_activeConsumer.load(std::memory_order_acquire) == consumer) stopPromiscuous();
}

void setPromiscuousChannel(uint8_t channel) { esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE); }

}  // namespace recon
