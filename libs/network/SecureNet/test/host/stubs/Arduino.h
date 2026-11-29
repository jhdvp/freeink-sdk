#pragma once
// Host stub: a virtual clock (delay advances it instantly), the small
// String/IPAddress surface SecureHttpClient and DeadlineDns touch, and just
// enough lwIP wiring (lwip/ip_addr.h) for the address conversions to compile.
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "lwip/ip_addr.h"

inline unsigned long& fakeNow() {
  static unsigned long now = 0;
  return now;
}
inline unsigned long millis() { return fakeNow(); }
inline void delay(unsigned long ms) { fakeNow() += ms; }

class String {
 public:
  String(const char* s = "") : s_(s) {}
  const char* c_str() const { return s_.c_str(); }

 private:
  std::string s_;
};

enum IPType { IPv4 = 0, IPv6 = 1 };

class IPAddress {
 public:
  IPAddress() = default;
  explicit IPAddress(uint32_t address) : type_(IPv4) { memcpy(bytes_, &address, 4); }
  explicit IPAddress(const ip_addr_t* addr) {
    if (IP_IS_V6(addr)) {
      type_ = IPv6;
      memcpy(bytes_, ip_2_ip6(addr)->addr, 16);
    } else {
      type_ = IPv4;
      memset(bytes_, 0, sizeof(bytes_));
      memcpy(bytes_, &ip_2_ip4(addr)->addr, 4);
    }
  }
  IPAddress(IPType ip_type, const uint8_t* address) : type_(ip_type) { memcpy(bytes_, address, 16); }
  bool isV6() const { return type_ == IPv6; }
  IPType type() const { return type_; }
  uint8_t operator[](int digit) const { return bytes_[digit]; }
  const uint8_t* bytes() const { return bytes_; }

  // Mirrors the core: try IPv4, then IPv6 (one "::" run accepted, no zones).
  bool fromString(const char* address) {
    if (!address) return false;
    uint32_t v4 = 0;
    if (parseV4(address, v4)) {
      *this = IPAddress(v4);
      return true;
    }
    return parseV6(address);
  }

 private:
  static bool parseV4(const char* s, uint32_t& out) {
    uint8_t bytes[4];
    int filled = 0;
    const char* p = s;
    while (filled < 4) {
      if (*p < '0' || *p > '9') return false;
      unsigned value = 0;
      int digits = 0;
      while (*p >= '0' && *p <= '9') {
        value = value * 10 + static_cast<unsigned>(*p - '0');
        if (value > 255 || ++digits > 3) return false;
        ++p;
      }
      bytes[filled++] = static_cast<uint8_t>(value);
      if (*p == '\0') break;
      if (*p != '.' || filled == 4) return false;
      ++p;
    }
    if (*p != '\0' || filled != 4) return false;
    memcpy(&out, bytes, sizeof(out));
    return true;
  }

  bool parseV6(const char* s) {
    uint16_t groups[8];
    int count = 0;
    int compressAt = -1;
    const char* p = s;
    if (p[0] == ':' && p[1] == ':') {
      compressAt = 0;
      p += 2;
    } else if (p[0] == ':') {
      return false;
    }
    while (*p != '\0') {
      unsigned value = 0;
      int digits = 0;
      while (isxdigit(static_cast<unsigned char>(*p)) && digits < 4) {
        const char c = static_cast<char>(tolower(static_cast<unsigned char>(*p)));
        value = value * 16 + static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
        ++digits;
        ++p;
      }
      if (digits == 0 || count >= 8) return false;
      groups[count++] = static_cast<uint16_t>(value);
      if (*p == '\0') break;
      if (*p != ':') return false;
      ++p;
      if (*p == ':') {
        if (compressAt >= 0) return false;
        compressAt = count;
        ++p;
      } else if (*p == '\0') {
        return false;  // trailing single colon
      }
    }
    if (compressAt < 0) {
      if (count != 8) return false;
    } else if (count > 7) {
      return false;
    }
    uint16_t full[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    if (compressAt < 0) {
      memcpy(full, groups, sizeof(groups));
    } else {
      memcpy(full, groups, static_cast<size_t>(compressAt) * sizeof(uint16_t));
      const int tail = count - compressAt;
      memcpy(full + (8 - tail), groups + compressAt, static_cast<size_t>(tail) * sizeof(uint16_t));
    }
    for (int i = 0; i < 8; ++i) {
      bytes_[2 * i] = static_cast<uint8_t>(full[i] >> 8);
      bytes_[2 * i + 1] = static_cast<uint8_t>(full[i] & 0xff);
    }
    type_ = IPv6;
    return true;
  }

  IPType type_ = IPv4;
  uint8_t bytes_[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
};
