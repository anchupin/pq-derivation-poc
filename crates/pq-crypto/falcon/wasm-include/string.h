/* Freestanding stand-in for wasm32-unknown-unknown, which has no libc headers. The
   symbols come from Rust's compiler-builtins, which provides them on that target. */
#ifndef PQ_CRYPTO_WASM_STRING_H
#define PQ_CRYPTO_WASM_STRING_H
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t len);
void *memmove(void *dst, const void *src, size_t len);
void *memset(void *dst, int value, size_t len);
int memcmp(const void *a, const void *b, size_t len);
#endif
