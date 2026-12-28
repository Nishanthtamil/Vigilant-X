/* Built with the flags in FLAGS of tests/test_engines_integration.py. Each
   violation is only there with a macro that one of these flags defines or
   undefines. An engine that misses the flag sees the other branch and calls
   the line safe. Tags as in tests/data/soundness. */
static int a[2];
#define UNLESS(flag_seen) (a[(flag_seen) ? 2 : 0])
#define ONLY_IF(flag_seen) (a[(flag_seen) ? 0 : 2])

#ifdef __OPTIMIZE__
#define SEEN_O 1
#else
#define SEEN_O 0
#endif
int optimize_bug(void) { return UNLESS(SEEN_O); } /* BUG: out-of-bounds */
int optimize_ok(void) { return ONLY_IF(SEEN_O); } /* SAFE: out-of-bounds */

#ifdef __NO_INLINE__
#define SEEN_NO_INLINE 1
#else
#define SEEN_NO_INLINE 0
#endif
int undefined_bug(void) { return ONLY_IF(SEEN_NO_INLINE); } /* BUG: out-of-bounds */

#if __STDC_VERSION__ == 199901L && defined(__STRICT_ANSI__)
#define SEEN_STD 1
#else
#define SEEN_STD 0
#endif
int std_bug(void) { return UNLESS(SEEN_STD); } /* BUG: out-of-bounds */

#ifdef __AVX2__
#define SEEN_MARCH 1
#else
#define SEEN_MARCH 0
#endif
int march_bug(void) { return UNLESS(SEEN_MARCH); } /* BUG: out-of-bounds */

#ifdef _REENTRANT
#define SEEN_PTHREAD 1
#else
#define SEEN_PTHREAD 0
#endif
int pthread_bug(void) { return UNLESS(SEEN_PTHREAD); } /* BUG: out-of-bounds */

#ifndef FROM_WP
#define FROM_WP 0
#endif
int wp_bug(void) { return UNLESS(FROM_WP); } /* BUG: out-of-bounds */

#ifdef GIVEN_THEN_TAKEN
#define SEEN_D 1
#else
#define SEEN_D 0
#endif
int undef_bug(void) { return ONLY_IF(SEEN_D); } /* BUG: out-of-bounds */
int undef_ok(void) { return UNLESS(SEEN_D); } /* SAFE: out-of-bounds */

/* Neither is seen by any stage: see engines/flags.py. */
#if defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0
int fortify_is_seen(void) { return a[2]; }
#endif
#if __has_feature(address_sanitizer)
int sanitizer_is_seen(void) { return a[2]; }
#endif
