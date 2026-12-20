#pragma once

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace captive_portal {

inline constexpr std::size_t kMaxTestFieldBytes = 128;
inline constexpr std::size_t kMaxCustomFields = 16;
inline constexpr std::size_t kMaxCustomFieldNameBytes = 64;
inline constexpr std::size_t kMaxCustomFieldValueBytes = 256;
inline constexpr std::size_t kMaxCustomBodyBytes = 16384;

using CustomField = std::pair<std::string, std::string>;

constexpr bool isValidSsid(std::string_view ssid) {
  return !ssid.empty() && ssid.size() <= 32 && std::none_of(ssid.begin(), ssid.end(), [](char ch) {
    return ch == '\0' || static_cast<unsigned char>(ch) < 0x20 || ch == 0x7F;
  });
}

constexpr bool acceptsCustomField(std::string_view name, std::string_view value) {
  return !name.empty() && name.size() <= kMaxCustomFieldNameBytes && value.size() <= kMaxCustomFieldValueBytes &&
         std::none_of(name.begin(), name.end(), [](char ch) { return ch == '\0'; }) &&
         std::none_of(value.begin(), value.end(), [](char ch) { return ch == '\0'; });
}

inline bool decodeFormComponent(std::string_view encoded, std::string& decoded, std::size_t maxBytes) {
  decoded.clear();
  if (encoded.size() > maxBytes * 3) return false;
  for (std::size_t i = 0; i < encoded.size(); ++i) {
    char ch = encoded[i];
    if (ch == '%') {
      if (i + 2 >= encoded.size()) return false;
      const auto hex = [](char digit) -> int {
        if (digit >= '0' && digit <= '9') return digit - '0';
        if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
        if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
        return -1;
      };
      const int high = hex(encoded[++i]);
      const int low = hex(encoded[++i]);
      if (high < 0 || low < 0) return false;
      ch = static_cast<char>((high << 4) | low);
    } else if (ch == '+') {
      ch = ' ';
    }
    if (ch == '\0' || decoded.size() >= maxBytes) return false;
    decoded.push_back(ch);
  }
  return true;
}

inline bool parseCustomForm(std::string_view body, std::vector<CustomField>& fields) {
  fields.clear();
  if (body.empty() || body.size() > kMaxCustomBodyBytes) return false;
  std::size_t offset = 0;
  while (offset < body.size()) {
    if (fields.size() == kMaxCustomFields) return false;
    const std::size_t end = body.find('&', offset);
    const std::string_view segment = body.substr(offset, end == body.npos ? end : end - offset);
    const std::size_t equals = segment.find('=');
    if (equals == segment.npos) return false;
    CustomField field;
    if (!decodeFormComponent(segment.substr(0, equals), field.first, kMaxCustomFieldNameBytes) ||
        !decodeFormComponent(segment.substr(equals + 1), field.second, kMaxCustomFieldValueBytes) ||
        !acceptsCustomField(field.first, field.second)) {
      return false;
    }
    fields.push_back(std::move(field));
    if (end == body.npos) break;
    offset = end + 1;
    if (offset == body.size()) return false;
  }
  return true;
}

constexpr bool isSafeHtmlFilename(std::string_view name) {
  if (name.size() < 6 || name.size() > 96 || name.front() == '.') return false;
  constexpr std::string_view suffix = ".html";
  const std::size_t suffixStart = name.size() - suffix.size();
  for (std::size_t i = 0; i < suffix.size(); ++i) {
    char ch = name[suffixStart + i];
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    if (ch != suffix[i]) return false;
  }
  return std::all_of(name.begin(), name.end(), [](char ch) {
    const bool alphaNumeric = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
    return alphaNumeric || ch == '.' || ch == '_' || ch == '-';
  });
}

constexpr bool acceptsTestSubmission(std::string_view consent, std::string_view username, std::string_view passphrase) {
  if (consent != "yes" || username.empty() || passphrase.empty() || username.size() > kMaxTestFieldBytes ||
      passphrase.size() > kMaxTestFieldBytes) {
    return false;
  }
  return std::none_of(username.begin(), username.end(), [](char ch) { return ch == '\0'; }) &&
         std::none_of(passphrase.begin(), passphrase.end(), [](char ch) { return ch == '\0'; });
}

}  // namespace captive_portal
