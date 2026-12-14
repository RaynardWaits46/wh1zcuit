// TEST-ONLY. Simulates a broken NVS partition at boot so the NvsGuard.h
// refusal can be checked on hardware without touching the stored data.
//
// Compiled to nothing unless WH1ZW1T_NVS_FAULT is defined, which only the
// x4c-nvsfault-* environments in platformio.ini do (together with
// -Wl,--wrap=nvs_flash_init). release.py builds only x4c-gh_release, so this
// can't reach a published release.
//
//   WH1ZW1T_NVS_FAULT=1  every nvs_flash_init() returns ESP_ERR_NVS_NO_FREE_PAGES
//   WH1ZW1T_NVS_FAULT=2  every nvs_flash_init() returns ESP_ERR_NVS_NEW_VERSION_FOUND
//
// The real init never runs, so NVS stays uninitialized: every open fails and
// nothing stored can be read or changed. The Arduino
// core reacts to either code by erasing the whole NVS partition; NvsGuard
// refuses that erase. Pass: the tool menu stays locked for the whole fault
// session, and after the normal build is reinstalled (erase unchecked) the
// same PIN and authenticator accounts still work.
#ifdef WH1ZW1T_NVS_FAULT

#include <esp_err.h>
#include <nvs.h>  // ESP_ERR_NVS_* codes

#include "NvsFaultInject.h"

#if WH1ZW1T_NVS_FAULT == 1
#define WH1ZW1T_NVS_FAULT_CODE ESP_ERR_NVS_NO_FREE_PAGES
#elif WH1ZW1T_NVS_FAULT == 2
#define WH1ZW1T_NVS_FAULT_CODE ESP_ERR_NVS_NEW_VERSION_FOUND
#else
#error "WH1ZW1T_NVS_FAULT must be 1 (NO_FREE_PAGES) or 2 (NEW_VERSION_FOUND)"
#endif

namespace {
// Runs before Serial is up, so it only counts; SecurityPinActivity logs it.
int g_calls = 0;
}  // namespace

extern "C" esp_err_t __wrap_nvs_flash_init(void) {
  ++g_calls;
  return WH1ZW1T_NVS_FAULT_CODE;
}

namespace recon::nvsfault {
int injectedCalls() { return g_calls; }
const char* injectedName() {
  return WH1ZW1T_NVS_FAULT == 1 ? "ESP_ERR_NVS_NO_FREE_PAGES" : "ESP_ERR_NVS_NEW_VERSION_FOUND";
}
}  // namespace recon::nvsfault

#endif  // WH1ZW1T_NVS_FAULT
