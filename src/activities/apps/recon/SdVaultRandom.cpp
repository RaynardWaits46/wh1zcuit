#include "SdVaultRandom.h"

#include <bootloader_random.h>
#include <esp_random.h>
#include <mbedtls/hmac_drbg.h>
#include <mbedtls/platform_util.h>

namespace recon::sdcrypt {
namespace {
mbedtls_hmac_drbg_context rng;
bool ready = false;
}  // namespace

void seedRandom() {
  // The SAR entropy source must be released before board ADC and radio initialization.
  uint8_t seed[48];
  bootloader_random_enable();
  esp_fill_random(seed, sizeof(seed));
  bootloader_random_disable();
  mbedtls_hmac_drbg_init(&rng);
  ready = mbedtls_hmac_drbg_seed_buf(&rng, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), seed, sizeof(seed)) == 0;
  mbedtls_platform_zeroize(seed, sizeof(seed));
}

bool randomBytes(uint8_t* out, size_t size) { return ready && mbedtls_hmac_drbg_random(&rng, out, size) == 0; }
}  // namespace recon::sdcrypt
