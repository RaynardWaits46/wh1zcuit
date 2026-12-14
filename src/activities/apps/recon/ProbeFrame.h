#pragma once

#include <cstdint>
#include <cstring>

// Pure 802.11 probe-request parsing for the recon tiles (probe sniffer, and the
// crowd-density tile that follows; device fingerprint walks its own elements). Extracts the requesting
// MAC and requested SSID from a raw management frame. No radio/heap/display
// deps, so it is unit-tested natively; RSSI and channel come from the radio
// metadata, not the frame, so the caller supplies those.
namespace recon {

struct ProbeRequest {
  uint8_t srcMac[6];  // Address 2 = the requesting station
  char ssid[33];      // null-terminated; "" for a wildcard/broadcast probe
};

// True when `frame` (length `len`, from the promiscuous payload) is a probe
// request, filling `out`. Bounds-checked: a truncated or malformed SSID element
// yields an empty SSID rather than an over-read.
inline bool parseProbeRequest(const uint8_t* frame, uint16_t len, ProbeRequest& out) {
  if (len < 24) return false;                   // shorter than the 802.11 management header
  if ((frame[0] & 0xFC) != 0x40) return false;  // not type 0 / subtype 4 (probe request)

  memcpy(out.srcMac, frame + 10, 6);
  out.ssid[0] = '\0';

  // The Order bit adds a four-byte HT Control field after the management header.
  const uint16_t elementOffset = (frame[1] & 0x80) ? 28 : 24;
  if (len >= elementOffset + 2) {
    const uint8_t tag = frame[elementOffset];
    const uint8_t tagLen = frame[elementOffset + 1];
    if (tag == 0 && tagLen > 0 && tagLen <= 32 && elementOffset + 2 + tagLen <= len) {
      memcpy(out.ssid, frame + elementOffset + 2, tagLen);
      out.ssid[tagLen] = '\0';
    }
  }
  return true;
}

}  // namespace recon
