#include <cstdint>

#if defined(X4C_PRIVATE_DEAUTH_TX) && defined(FREEINK_DEVICE_X4CLASSIC)
// The private X4C build links a project-local Wi-Fi archive with this symbol
// weakened. Only Deauther currently calls esp_wifi_80211_tx in X4C builds.
extern "C" int ieee80211_raw_frame_sanity_check(int32_t, int32_t, int32_t) { return 0; }
#endif
