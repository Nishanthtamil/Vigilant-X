/* Violations that happen inside a modelled libc call.
 *
 * Annotations, per line and obligation kind (test_engines_integration.py):
 *   BUG   a real violation: no engine may call it safe.
 *   DEEP  a real violation beyond the unwinding bound: BOUNDED_SAFE is
 *         allowed, PROVEN_SAFE is not.
 *   SAFE  must be proven by at least one engine, so the tests cannot pass by
 *         answering UNKNOWN everywhere. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void memcpy_bad(void) {
  char a[4], b[8] = {0};
  memcpy(a, b, 8); /* BUG: out-of-bounds */
}
void memcpy_read_bad(void) {
  char a[8], b[4] = {0};
  memcpy(a, b, 8); /* BUG: out-of-bounds */
}
void memcpy_ok(void) {
  char a[8], b[8] = {0};
  memcpy(a, b, 8); /* SAFE: out-of-bounds, null-deref */
}
void memmove_bad(void) {
  char a[4], b[8] = {0};
  memmove(a, b, 8); /* BUG: out-of-bounds */
}
void memmove_ok(void) {
  char a[8], b[8] = {0};
  memmove(a, b, 8); /* SAFE: out-of-bounds, null-deref */
}
void memset_bad(void) {
  char a[4];
  memset(a, 0, 5); /* BUG: out-of-bounds */
}
void memset_arbitrary_size(int n) {
  char a[4];
  memset(a, 0, n); /* BUG: out-of-bounds */
}
void memset_ok(void) {
  char a[4];
  memset(a, 0, 4); /* SAFE: out-of-bounds, null-deref */
}
void memset_null(void) {
  char *p = malloc(4);
  memset(p, 0, 4); /* BUG: null-deref */
  free(p);
}
void strcpy_bad(void) {
  char a[3];
  strcpy(a, "abc"); /* BUG: out-of-bounds */
}
void strcpy_ok(void) {
  char a[4];
  strcpy(a, "abc"); /* SAFE: out-of-bounds, null-deref */
}
unsigned long strlen_bad(void) {
  char a[2] = {'x', 'y'};
  return strlen(a); /* BUG: out-of-bounds */
}
unsigned long strlen_ok(void) {
  char a[2] = {'x', 0};
  return strlen(a); /* SAFE: out-of-bounds, null-deref */
}
static void copy_into(char *d, const char *s) {
  strcpy(d, s); /* BUG: out-of-bounds */
}
void call_copy(void) {
  char a[2];
  copy_into(a, "long");
}
void memcpy_freed(void) {
  char d[4];
  char *p = malloc(4);
  if (!p) return;
  memset(p, 0, 4);
  free(p);
  memcpy(d, p, 4); /* BUG: use-after-free */
}
unsigned long strlen_freed(void) {
  char *p = malloc(4);
  if (!p) return 0;
  strcpy(p, "abc");
  free(p);
  return strlen(p); /* BUG: use-after-free */
}
void strcpy_freed(void) {
  char *p = malloc(4);
  if (!p) return;
  free(p);
  strcpy(p, "abc"); /* BUG: use-after-free */
}
void memset_freed(void) {
  char *p = malloc(4);
  if (!p) return;
  free(p);
  memset(p, 0, 4); /* BUG: use-after-free */
}
void memmove_freed(void) {
  char d[4];
  char *p = malloc(4);
  if (!p) return;
  memset(p, 0, 4);
  free(p);
  memmove(d, p, 4); /* BUG: use-after-free */
}
void printf_freed(void) {
  char *p = malloc(4);
  if (!p) return;
  strcpy(p, "abc");
  free(p);
  printf("%s", p); /* BUG: use-after-free */
}
void printf_unterminated(void) {
  char a[2] = {'a', 'b'};
  printf("%s", a); /* BUG: out-of-bounds */
}
void puts_unterminated(void) {
  char a[2] = {'a', 'b'};
  puts(a); /* BUG: out-of-bounds */
}
