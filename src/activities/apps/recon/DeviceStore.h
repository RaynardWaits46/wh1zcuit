#pragma once

#include <cstddef>
#include <cstdint>

namespace recon {

// Result of a read: Missing means "verifiably not there", never "couldn't tell".
enum class Io { Ok, Missing, Error };

// Small wrapper over ESP-IDF NVS for tool secrets that must not live on the
// removable SD card (the PIN record and TOTP seeds). NVS writes a new entry
// before retiring the old one, so a power cut during setBlob() leaves the
// previous value readable. NVS is not encrypted on this board (flash
// encryption is off): anyone with the reader and a USB cable can dump it. It
// protects against card removal and File Transfer, not against a flash dump.
namespace devicestore {

// Reads blob `key` into buf (capacity len). On Ok, len is the stored size. A
// stored blob larger than len is an Error.
Io getBlob(const char* ns, const char* key, uint8_t* buf, size_t& len);

// Writes and commits, then reads the whole blob back and compares every byte.
// True only on an exact match.
bool setBlob(const char* ns, const char* key, const uint8_t* buf, size_t len);

Io getU8(const char* ns, const char* key, uint8_t& value);
bool setU8(const char* ns, const char* key, uint8_t value);

// True when the key is verifiably absent afterwards.
bool erase(const char* ns, const char* key);

// Ok if the key exists, Missing if it verifiably doesn't, Error otherwise.
Io present(const char* ns, const char* key);

// True when blob `key` exists and equals buf byte for byte.
bool matches(const char* ns, const char* key, const uint8_t* buf, size_t len);

}  // namespace devicestore

}  // namespace recon
