#include "NvsGuard.h"

#include <esp_err.h>
#include <esp_partition.h>

namespace {
bool g_refused = false;
}  // namespace

extern "C" esp_err_t __real_esp_partition_erase_range(const esp_partition_t* partition, size_t offset, size_t size);

extern "C" esp_err_t __wrap_esp_partition_erase_range(const esp_partition_t* partition, size_t offset, size_t size) {
  if (partition && recon::nvsguard::isWholeNvsErase(partition->type == ESP_PARTITION_TYPE_DATA &&
                                                        partition->subtype == ESP_PARTITION_SUBTYPE_DATA_NVS,
                                                    offset, size, partition->size)) {
    g_refused = true;
    return ESP_FAIL;
  }
  return __real_esp_partition_erase_range(partition, offset, size);
}

namespace recon::nvsguard {
bool formatRefused() { return g_refused; }
}  // namespace recon::nvsguard
