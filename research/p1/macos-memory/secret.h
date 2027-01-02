// The made-up secret that the victim holds. It is computed, so that no program has it in its file.
#pragma once
#include <stddef.h>

#define SECRET_BYTES 4096

static void make_secret(unsigned char *place) {
    unsigned state = 0x5A17C0DE;
    for (size_t one = 0; one < SECRET_BYTES; one++) {
        state = state * 1103515245 + 12345;
        place[one] = (unsigned char)(state >> 16);
    }
}
