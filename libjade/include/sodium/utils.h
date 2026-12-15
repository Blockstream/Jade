#ifndef _LIBJADE_SODIUM_UTILS_H_
#define _LIBJADE_SODIUM_UTILS_H_ 1

// Note bool return: only used for equality/inequality by Jade
static inline bool sodium_memcmp(const void* p, const void* p2, size_t n) { return !mem_is_equal(p, p2, n); };

static inline bool sodium_is_zero(const void* p, const size_t n) { return mem_is_zero(p, n); }

#endif // _LIBJADE_SODIUM_UTILS_H_
