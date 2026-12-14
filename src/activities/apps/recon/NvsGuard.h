#pragma once

#include <cstddef>

// The Arduino core's startup erases the whole default NVS partition when
// nvs_flash_init() reports ESP_ERR_NVS_NO_FREE_PAGES or
// ESP_ERR_NVS_NEW_VERSION_FOUND, then retries. That partition holds the PIN
// record, the attempt count, the pending-wipe marker and the TOTP accounts, so
// a silent format would unlock the tool menu and forget an unfinished wipe.
// NvsGuard.cpp wraps esp_partition_erase_range (linker --wrap, see
// platformio.ini) and refuses only a whole-partition erase of NVS. NVS's own
// page erases (one sector at a time) and every other partition pass through.
// With the format refused, NVS stays uninitialized, every read reports an
// error, and PinStore.h keeps the menu locked until NVS is repaired or the
// reader is fully erased on purpose from the web flasher.
namespace recon::nvsguard {

inline bool isWholeNvsErase(bool isNvsPartition, size_t offset, size_t size, size_t partitionSize) {
  return isNvsPartition && offset == 0 && size >= partitionSize;
}

// True if a whole-NVS erase was refused since boot.
bool formatRefused();

}  // namespace recon::nvsguard
