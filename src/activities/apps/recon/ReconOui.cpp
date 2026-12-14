#include "ReconOui.h"

#include <array>

namespace recon {
namespace {
struct OuiEntry {
  uint32_t oui;
  const char* vendor;
};

// Keep this common-vendor subset small; absent prefixes remain unknown.
constexpr std::array<OuiEntry, 155> kOuiTable{{
    {0x0000F0, "Samsung"},   {0x0002B3, "Intel"},     {0x000347, "Intel"},     {0x000393, "Apple"},
    {0x000423, "Intel"},     {0x000502, "Apple"},     {0x0007AB, "Samsung"},   {0x000A27, "Apple"},
    {0x000A95, "Apple"},     {0x000CF1, "Intel"},     {0x000D93, "Apple"},     {0x000E0C, "Intel"},
    {0x0010FA, "Apple"},     {0x001124, "Apple"},     {0x0012FB, "Samsung"},   {0x001302, "Intel"},
    {0x001377, "Samsung"},   {0x001451, "Apple"},     {0x001500, "Intel"},     {0x00155D, "Microsoft"},
    {0x001599, "Samsung"},   {0x001632, "Samsung"},   {0x00166F, "Intel"},     {0x0016CB, "Apple"},
    {0x0017C9, "Samsung"},   {0x0017F2, "Apple"},     {0x0017FA, "Microsoft"}, {0x0019D1, "Intel"},
    {0x0019E3, "Apple"},     {0x001A11, "Google"},    {0x001A8A, "Samsung"},   {0x001B63, "Apple"},
    {0x001B77, "Intel"},     {0x001CB3, "Apple"},     {0x001CBF, "Intel"},     {0x001D25, "Samsung"},
    {0x001D4F, "Apple"},     {0x001DD8, "Microsoft"}, {0x001DE0, "Intel"},     {0x001E52, "Apple"},
    {0x001E64, "Intel"},     {0x001EC2, "Apple"},     {0x001EE1, "Samsung"},   {0x001F3B, "Intel"},
    {0x001F5B, "Apple"},     {0x001FF3, "Apple"},     {0x002119, "Samsung"},   {0x00215C, "Intel"},
    {0x0021E9, "Apple"},     {0x002241, "Apple"},     {0x002248, "Microsoft"}, {0x0022FB, "Intel"},
    {0x002312, "Apple"},     {0x002332, "Apple"},     {0x002339, "Samsung"},   {0x0023DF, "Apple"},
    {0x002436, "Apple"},     {0x002454, "Samsung"},   {0x0024D6, "Intel"},     {0x002500, "Apple"},
    {0x00254B, "Apple"},     {0x0025AE, "Microsoft"}, {0x0025BC, "Apple"},     {0x002608, "Apple"},
    {0x002637, "Samsung"},   {0x00264A, "Apple"},     {0x0026B0, "Apple"},     {0x0026BB, "Apple"},
    {0x0026C6, "Intel"},     {0x0050F2, "Microsoft"}, {0x00FC8B, "Amazon"},    {0x0808C2, "Samsung"},
    {0x08373D, "Samsung"},   {0x08D42B, "Samsung"},   {0x0C1420, "Samsung"},   {0x0C47C9, "Amazon"},
    {0x101DC0, "Samsung"},   {0x1449E0, "Samsung"},   {0x183A2D, "Samsung"},   {0x18742E, "Amazon"},
    {0x1C62B8, "Samsung"},   {0x2013E0, "Samsung"},   {0x240AC4, "Espressif"}, {0x244B81, "Samsung"},
    {0x246F28, "Espressif"}, {0x24B2DE, "Espressif"}, {0x281878, "Microsoft"}, {0x28BAB5, "Samsung"},
    {0x2CAE2B, "Samsung"},   {0x3059B7, "Microsoft"}, {0x30AEA4, "Espressif"}, {0x30CDA7, "Samsung"},
    {0x3423BA, "Samsung"},   {0x34D270, "Amazon"},    {0x380197, "Samsung"},   {0x3C0754, "Apple"},
    {0x3C5A37, "Samsung"},   {0x3C5AB4, "Google"},    {0x3C71BF, "Espressif"}, {0x400E85, "Samsung"},
    {0x40A2DB, "Amazon"},    {0x40F520, "Espressif"}, {0x444E1A, "Samsung"},   {0x44650D, "Amazon"},
    {0x48137E, "Samsung"},   {0x483FDA, "Espressif"}, {0x485073, "Microsoft"}, {0x4C11AE, "Espressif"},
    {0x4CBCA5, "Samsung"},   {0x5001BB, "Samsung"},   {0x50DCE7, "Amazon"},    {0x546009, "Google"},
    {0x54880E, "Samsung"},   {0x5882A8, "Microsoft"}, {0x58C38B, "Samsung"},   {0x5C0A5B, "Samsung"},
    {0x5CCF7F, "Espressif"}, {0x600194, "Espressif"}, {0x6045BD, "Microsoft"}, {0x606BBD, "Samsung"},
    {0x64B310, "Samsung"},   {0x6837E9, "Amazon"},    {0x68C63A, "Espressif"}, {0x68EBAE, "Samsung"},
    {0x6C2F2C, "Samsung"},   {0x70F927, "Samsung"},   {0x7445CE, "Samsung"},   {0x74C246, "Amazon"},
    {0x7825AD, "Samsung"},   {0x7C0BC6, "Samsung"},   {0x7C1E52, "Microsoft"}, {0x7C9EBD, "Espressif"},
    {0x8018A7, "Samsung"},   {0x8425DB, "Samsung"},   {0x84CCA8, "Espressif"}, {0x84D6D0, "Amazon"},
    {0x84F3EB, "Espressif"}, {0x8CAAB5, "Espressif"}, {0x94EB2C, "Google"},    {0x985FD3, "Microsoft"},
    {0xA002DC, "Amazon"},    {0xA4CF12, "Espressif"}, {0xA4E57C, "Espressif"}, {0xAC63BE, "Amazon"},
    {0xAC67B2, "Espressif"}, {0xB40EDE, "Microsoft"}, {0xB4E62D, "Espressif"}, {0xC44F33, "Espressif"},
    {0xC83F26, "Microsoft"}, {0xC8C9A3, "Espressif"}, {0xCC50E3, "Espressif"}, {0xD48AFC, "Espressif"},
    {0xDC4F22, "Espressif"}, {0xE09806, "Espressif"}, {0xF4F5D8, "Google"},
}};

}  // namespace

std::string_view vendorForOui(const uint32_t oui24) {
  if (oui24 > 0xFFFFFF) return "Unknown vendor";
  if ((oui24 & 0x020000) != 0) return "Randomized / private";

  std::size_t first = 0;
  std::size_t last = kOuiTable.size();
  while (first < last) {
    const std::size_t middle = first + (last - first) / 2;
    if (kOuiTable[middle].oui < oui24) {
      first = middle + 1;
    } else {
      last = middle;
    }
  }
  if (first < kOuiTable.size() && kOuiTable[first].oui == oui24) return kOuiTable[first].vendor;
  return "Unknown vendor";
}

std::string_view vendorForMac(const uint8_t* mac) {
  if (mac == nullptr) return "Unknown vendor";
  const uint32_t oui = (static_cast<uint32_t>(mac[0]) << 16) | (static_cast<uint32_t>(mac[1]) << 8) | mac[2];
  return vendorForOui(oui);
}

}  // namespace recon
