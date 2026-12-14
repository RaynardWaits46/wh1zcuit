#pragma once

// TEST-ONLY hooks for NvsFaultInject.cpp; present only in x4c-nvsfault-* builds.
#ifdef WH1ZW1T_NVS_FAULT
namespace recon::nvsfault {
// How many nvs_flash_init() calls were failed since boot.
int injectedCalls();
// The error code being injected, as text.
const char* injectedName();
}  // namespace recon::nvsfault
#endif
