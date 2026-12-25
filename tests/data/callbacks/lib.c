/* A library whose user supplies the allocator. HELD = safe, but only if the
 * callbacks keep the promises in contracts.toml; BUG = must never be called safe.
 * The bugs are there with an allocator that does keep them. */
#include "lib.h"
int ok(stream *s) {
  if (!s) return 0;
  char *p = ALLOC(s, 2, 4);
  if (!p) return 0;
  p[7] = 1; /* HELD: null-deref, out-of-bounds, use-after-free */
  RELEASE(s, p);
  return 0;
}
int too_far(stream *s) {
  char *p = ALLOC(s, 2, 4);
  if (!p) return 0;
  p[8] = 1; /* BUG: out-of-bounds */
  return 0;
}
int not_checked(stream *s) {
  char *p = ALLOC(s, 2, 4);
  p[0] = 1; /* BUG: null-deref */
  return 0;
}
int size_wraps(stream *s, unsigned n) {
  if (n < 2) return 0;
  char *p = ALLOC(s, n, 4);
  if (!p) return 0;
  p[n] = 1; /* BUG: out-of-bounds */
  return 0;
}
int not_filled(stream *s) {
  int a[2] = {0};
  unsigned char *p = ALLOC(s, 1, 1);
  if (!p) return 0;
  return a[p[0]]; /* BUG: out-of-bounds */
}
int read_after(stream *s) {
  char *p = ALLOC(s, 2, 4);
  if (!p) return 0;
  p[0] = 1;
  RELEASE(s, p);
  return p[0]; /* BUG: use-after-free */
}
int no_stream(void) {
  stream *s = 0;
  char *p = ALLOC(s, 2, 4); /* BUG: null-deref */
  return p != 0;
}
int old_block(stream *s) {
  char *p = ALLOC(s, 2, 4);
  if (!p) return 0;
  p[0] = 1;
  char *q = s->grow(p, 16);
  if (!q) return p[0];
  return p[0]; /* BUG: use-after-free */
}
int grown_to_zero(stream *s, unsigned n) {
  char *p = ALLOC(s, 2, 4);
  if (!p) return 0;
  p[0] = 1;
  char *q = s->grow(p, n);
  if (!q) return p[0]; /* BUG: use-after-free */
  return 0;
}
int grown(stream *s) {
  if (!s) return 0;
  char *p = ALLOC(s, 2, 4);
  if (!p) return 0;
  char *q = s->grow(p, 16);
  if (!q) return 0;
  q[15] = 1; /* HELD: out-of-bounds, null-deref */
  return 0;
}
int without(void) {
  int a[2] = {0};
  return a[1]; /* SAFE: out-of-bounds */
}
