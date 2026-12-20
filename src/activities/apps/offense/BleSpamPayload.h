#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace ble_spam {

enum class Type : uint8_t { AppleActions, Android, Windows, Samsung, All };

constexpr int kTypeCount = 5;

struct Advertisement {
  std::array<uint8_t, 31> bytes{};
  size_t size = 0;
};

inline Type nextType(uint32_t index) { return static_cast<Type>(index % (kTypeCount - 1)); }

inline std::array<uint8_t, 6> makeStaticAddress(uint32_t low, uint32_t high) {
  return {static_cast<uint8_t>(low | 0x01), static_cast<uint8_t>((low >> 8) & 0xFE),
          static_cast<uint8_t>(low >> 16),  static_cast<uint8_t>(low >> 24),
          static_cast<uint8_t>(high),       static_cast<uint8_t>((high >> 8) | 0xC0)};
}

template <typename Random>
Advertisement makeAdvertisement(Type type, Random random) {
  Advertisement advertisement;
  auto& bytes = advertisement.bytes;

  switch (type) {
    case Type::AppleActions: {
      bytes[1] = 0xFF;
      bytes[2] = 0x4C;
      bytes[3] = 0x00;
      if (random() % 10 != 0) {
        constexpr uint8_t actions[] = {0x27, 0x09, 0x02, 0x1E, 0x2B, 0x2F, 0x01, 0x06, 0x20};
        bytes[0] = 10;
        bytes[4] = 0x0F;
        bytes[5] = 0x05;
        bytes[6] = 0xC0;
        bytes[7] = actions[random() % sizeof(actions)];
        for (size_t i = 8; i < 11; ++i) bytes[i] = static_cast<uint8_t>(random());
        advertisement.size = 11;
      } else {
        constexpr uint16_t devices[] = {0x0220, 0x0F20, 0x1320, 0x1420, 0x0E20, 0x0A20, 0x0055, 0x0C20,
                                        0x1120, 0x0520, 0x1020, 0x0920, 0x1720, 0x1220, 0x1620};
        const uint16_t device = devices[random() % (sizeof(devices) / sizeof(devices[0]))];
        bytes[0] = 20;
        bytes[4] = 0x07;
        bytes[5] = 0x0F;
        bytes[6] = 0x00;
        bytes[7] = static_cast<uint8_t>(device >> 8);
        bytes[8] = static_cast<uint8_t>(device);
        bytes[9] = 0xAC;
        bytes[10] = 0x90;
        bytes[11] = 0x85;
        bytes[12] = 0x75;
        bytes[13] = 0x94;
        bytes[14] = 0x65;
        for (size_t i = 15; i < 20; ++i) bytes[i] = static_cast<uint8_t>(random());
        bytes[20] = 0x00;
        advertisement.size = 21;
      }
      break;
    }
    case Type::Android: {
      constexpr uint32_t modelIds[] = {0x0001F0, 0x000047, 0x470000, 0x00B727, 0xCD8256,
                                       0x0000F0, 0x000006, 0x00000A, 0x00000B, 0x00000C};
      const uint32_t modelId = modelIds[random() % (sizeof(modelIds) / sizeof(modelIds[0]))];
      bytes[0] = 6;
      bytes[1] = 0x16;
      bytes[2] = 0x2C;
      bytes[3] = 0xFE;
      bytes[4] = static_cast<uint8_t>(modelId >> 16);
      bytes[5] = static_cast<uint8_t>(modelId >> 8);
      bytes[6] = static_cast<uint8_t>(modelId);
      advertisement.size = 7;
      break;
    }
    case Type::Windows: {
      bytes[0] = 2;
      bytes[1] = 0x01;
      bytes[2] = 0x06;
      bytes[3] = 11;
      bytes[4] = 0xFF;
      bytes[5] = 0x06;
      bytes[6] = 0x00;
      bytes[7] = 0x03;
      bytes[8] = 0x00;
      for (size_t i = 9; i < 15; ++i) bytes[i] = static_cast<uint8_t>(random());
      bytes[15] = 12;
      bytes[16] = 0x09;
      constexpr char prefix[] = "Device_";
      for (size_t i = 0; i < sizeof(prefix) - 1; ++i) bytes[17 + i] = prefix[i];
      constexpr char hex[] = "0123456789ABCDEF";
      const uint16_t suffix = static_cast<uint16_t>(random());
      for (size_t i = 0; i < 4; ++i) bytes[24 + i] = hex[(suffix >> (12 - i * 4)) & 0x0F];
      advertisement.size = 28;
      break;
    }
    case Type::Samsung: {
      bytes[0] = 16;
      bytes[1] = 0xFF;
      bytes[2] = 0x75;
      bytes[3] = 0x00;
      bytes[4] = 0x01;
      for (size_t i = 5; i < 17; ++i) bytes[i] = static_cast<uint8_t>(random());
      advertisement.size = 17;
      break;
    }
    case Type::All:
      break;
  }

  return advertisement;
}

}  // namespace ble_spam
