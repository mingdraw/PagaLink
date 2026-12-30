#pragma once
#include <stdint.h>

// Bounded, newline-separated numeric addresses. No resolver names are logged.
void pagalink_nameservers(char *out, int capacity);
void pagalink_lan(uint32_t index, char *out, int capacity);
void pagalink_resolve(uint32_t index, const char *host, char *out, int capacity);
