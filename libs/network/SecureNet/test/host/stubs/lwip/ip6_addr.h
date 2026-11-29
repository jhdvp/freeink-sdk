#pragma once
// Host stub: the IPv6 predicates hasGlobalIPv6() reads. Address words are
// raw memory like lwIP's network-order storage, so the global-scope test
// inspects the first wire byte.
#include "lwip/ip_addr.h"

#define LWIP_IPV6_NUM_ADDRESSES 4
#define IP6_ADDR_VALID 0x01U

#define ip6_addr_isvalid(addr_state) (((addr_state) & IP6_ADDR_VALID) != 0)
#define ip6_addr_isglobal(ip6addr) ((reinterpret_cast<const uint8_t*>(&(ip6addr)->addr)[0] & 0xe0U) == 0x20U)
