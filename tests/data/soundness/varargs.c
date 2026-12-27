/* Variable arguments. A harness passes none, so a function that reads its own
   is not judged from there: every value is possible. */
#include <stdarg.h>
#include <stdio.h>

static int cells[4];

int va_index(int n, ...) {
  va_list ap;
  va_start(ap, n);
  int i = va_arg(ap, int);
  va_end(ap);
  return cells[i]; /* BUG: out-of-bounds */
}
int va_pointer(int n, ...) {
  va_list ap;
  va_start(ap, n);
  int *p = va_arg(ap, int *);
  va_end(ap);
  return p[4]; /* BUG: out-of-bounds, null-deref, use-after-free */
}
int va_from_list(va_list ap) {
  int i = va_arg(ap, int);
  return cells[i]; /* BUG: out-of-bounds */
}
int va_through_callee(int n, ...) {
  char b[4];
  va_list ap;
  va_start(ap, n);
  vsprintf(b, "%*d", ap); /* BUG: out-of-bounds */
  va_end(ap);
  return b[0];
}
/* The model gives up: no width, or a conversion it does not know. */
int scan_no_width(const char *unused) {
  char b[9];
  scanf("%s", b); /* BUG: out-of-bounds */
  return b[0];
}
int scan_no_width_literal(void) {
  char b[2];
  sscanf("abcdef", "%s", b); /* BUG: out-of-bounds */
  return b[0];
}
int scan_set(void) {
  char b[2];
  sscanf("abcdef", "%[a-z]", b); /* BUG: out-of-bounds */
  return b[0];
}
