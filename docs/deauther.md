# X4C Deauther

The Deauther selects one scanned AP and sends on that AP's channel. It does not
hop channels. Stop ends transmission and turns off promiscuous mode. Leaving
the tile turns Wi-Fi off.

The packaged ESP32-S3 Wi-Fi library rejects deauthentication frames through its
raw-frame API. The original X4C build reported driver result 258
(`ESP_ERR_INVALID_ARG`) for every attempt. The X4C development and release builds use
`scripts/private_deauth_wifi.py` to check the exact packaged `libnet80211.a`,
copy it into the selected environment's ignored `.pio/build/` directory, and weaken only its
raw-frame type-check symbol. `src/PrivateDeauthFrameCheck.cpp` supplies the
replacement. The installed PlatformIO library is not modified. The script name
is retained from the earlier private test build.

This check applies to every raw Wi-Fi transmission in these X4C builds.
Deauther is currently its only caller. When adding another raw-transmit tile,
review its frame construction and do not assume the driver checks its type.

The build script pins the Wi-Fi archive by hash. A change to the packaged Wi-Fi
library stops the build until the override is reviewed against that version.
Ordinary CrossPoint source changes do not trigger this check. After a Wi-Fi SDK
update, verify that `firmware.map` links the project-local archive and resolves
`ieee80211_raw_frame_sanity_check` to `PrivateDeauthFrameCheck.cpp`.

"Driver accepted" means the transmit API returned `ESP_OK`; it does not prove
that a client received or obeyed the frame. On the X4C, an authorized test on
channel 1 showed accepted frames, zero rejections, loss of the test client's
connection while the tile ran, and reconnection after Stop.
