/* The callee is in another unit, so ESBMC gets both files of the copy. */
#include "lib.h"
void *new_block(stream *s, unsigned n);
int linked_ok(stream *s) {
  char *p = new_block(s, 3);
  if (!p) return 0;
  p[2] = 1; /* HELD: out-of-bounds */
  return 0;
}
int linked_bad(stream *s) {
  char *p = new_block(s, 3);
  if (!p) return 0;
  p[3] = 1; /* BUG: out-of-bounds */
  return 0;
}
