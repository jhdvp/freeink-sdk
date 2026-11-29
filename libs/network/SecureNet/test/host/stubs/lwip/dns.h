#pragma once
// Host stub: a scripted asynchronous resolver, per address family.
// dns_gethostbyname_addrtype() records the completion callback and the test
// completes or fails it explicitly, which also models an answer arriving
// after the waiter left. The pending list is mutex-guarded so a second
// thread can play the lwIP thread that answers late (test_deadline_dns).
#include <cstdint>
#include <cstring>
#include <mutex>

#include "lwip/ip_addr.h"

typedef int err_t;
#define ERR_OK 0
#define ERR_MEM -1
#define ERR_INPROGRESS -5

#define LWIP_DNS_ADDRTYPE_IPV4 0
#define LWIP_DNS_ADDRTYPE_IPV6 1

typedef void (*dns_found_callback)(const char* name, const ip_addr_t* ipaddr, void* callback_arg);

struct FakeDnsPending {
  const char* host = nullptr;
  dns_found_callback found = nullptr;
  void* arg = nullptr;
  uint8_t addrtype = LWIP_DNS_ADDRTYPE_IPV4;
};

struct FakeDns {
  static constexpr int MAX_PENDING = 8;
  inline static FakeDnsPending pending[MAX_PENDING];
  inline static int pendingCount = 0;
  inline static int started = 0;
  inline static std::mutex lock;
  // Scripted outcome per family: ERR_OK answers synchronously from the
  // cache (immediateIpv4 / immediateV6Bytes), ERR_INPROGRESS queues the
  // query, any other error fails the start. failOnStart answers a queued
  // query with no address (NXDOMAIN) before dns_gethostbyname returns.
  inline static err_t immediate[2] = {ERR_INPROGRESS, ERR_INPROGRESS};
  inline static uint32_t immediateIpv4 = 0;
  inline static uint8_t immediateV6Bytes[16] = {0};
  inline static bool failOnStart[2] = {false, false};

  static void reset() {
    std::lock_guard<std::mutex> guard(lock);
    pendingCount = 0;
    started = 0;
    immediate[LWIP_DNS_ADDRTYPE_IPV4] = ERR_INPROGRESS;
    immediate[LWIP_DNS_ADDRTYPE_IPV6] = ERR_INPROGRESS;
    immediateIpv4 = 0;
    memset(immediateV6Bytes, 0, sizeof(immediateV6Bytes));
    failOnStart[LWIP_DNS_ADDRTYPE_IPV4] = false;
    failOnStart[LWIP_DNS_ADDRTYPE_IPV6] = false;
    for (auto& entry : pending) entry = FakeDnsPending{};
  }
};

inline void fakeDnsCompleteLocked(int index, uint32_t ipv4) {
  const FakeDnsPending entry = FakeDns::pending[index];
  FakeDns::pending[index] = FakeDnsPending{};
  if (!entry.found) return;
  ip_addr_t addr{};
  addr.type = IPADDR_TYPE_V4;
  addr.u_addr.ip4.addr = ipv4;
  entry.found(entry.host, &addr, entry.arg);
}

inline void fakeDnsCompleteV6Locked(int index, const uint8_t* bytes) {
  const FakeDnsPending entry = FakeDns::pending[index];
  FakeDns::pending[index] = FakeDnsPending{};
  if (!entry.found) return;
  ip_addr_t addr{};
  addr.type = IPADDR_TYPE_V6;
  memcpy(addr.u_addr.ip6.addr, bytes, 16);
  entry.found(entry.host, &addr, entry.arg);
}

inline void fakeDnsFailLocked(int index) {
  const FakeDnsPending entry = FakeDns::pending[index];
  FakeDns::pending[index] = FakeDnsPending{};
  if (entry.found) entry.found(entry.host, nullptr, entry.arg);
}

inline void fakeDnsComplete(int index, uint32_t ipv4) {
  std::lock_guard<std::mutex> guard(FakeDns::lock);
  fakeDnsCompleteLocked(index, ipv4);
}

inline void fakeDnsFail(int index) {
  std::lock_guard<std::mutex> guard(FakeDns::lock);
  fakeDnsFailLocked(index);
}

inline err_t dns_gethostbyname_addrtype(const char* hostname, ip_addr_t* addr, dns_found_callback found,
                                        void* callback_arg, uint8_t dns_addrtype) {
  std::lock_guard<std::mutex> guard(FakeDns::lock);
  FakeDns::started++;
  if (FakeDns::immediate[dns_addrtype] == ERR_OK) {
    if (dns_addrtype == LWIP_DNS_ADDRTYPE_IPV6) {
      addr->type = IPADDR_TYPE_V6;
      memcpy(addr->u_addr.ip6.addr, FakeDns::immediateV6Bytes, 16);
    } else {
      addr->type = IPADDR_TYPE_V4;
      addr->u_addr.ip4.addr = FakeDns::immediateIpv4;
    }
    return ERR_OK;
  }
  if (FakeDns::immediate[dns_addrtype] != ERR_INPROGRESS) return FakeDns::immediate[dns_addrtype];
  if (FakeDns::pendingCount >= FakeDns::MAX_PENDING) return ERR_MEM;
  FakeDns::pending[FakeDns::pendingCount++] = {hostname, found, callback_arg, dns_addrtype};
  if (FakeDns::failOnStart[dns_addrtype]) {
    FakeDns::failOnStart[dns_addrtype] = false;
    fakeDnsFailLocked(FakeDns::pendingCount - 1);
  }
  return ERR_INPROGRESS;
}
