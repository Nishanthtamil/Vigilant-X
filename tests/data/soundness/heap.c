/* Heap and stack allocation. Annotations: see libc.c. */
#include <stdlib.h>

int malloc_null(void) {
  int *p = malloc(4);
  *p = 1; /* BUG: null-deref */
  free(p);
  return 0;
}
int malloc_null_steers_index(void) {
  int a[4] = {0};
  int *p = malloc(4);
  int i = p ? 1 : 9;
  free(p);
  return a[i]; /* BUG: out-of-bounds */
}
int malloc_null_branch(void) {
  int a[2] = {0};
  int i = 5;
  int *p = malloc(4);
  if (!p) return a[i]; /* BUG: out-of-bounds */
  free(p);
  return 0;
}
int malloc_bad(void) {
  int *p = malloc(4);
  if (!p) return 0;
  p[1] = 1; /* BUG: out-of-bounds */
  free(p);
  return 0;
}
int malloc_ok(void) {
  int *p = malloc(4);
  if (!p) return 0;
  p[0] = 1; /* SAFE: out-of-bounds, null-deref, use-after-free */
  free(p);  /* SAFE: double-free */
  return 0;
}
int calloc_null(void) {
  int *p = calloc(2, 4);
  p[1] = 1; /* BUG: null-deref */
  free(p);
  return 0;
}
int calloc_bad(void) {
  int *p = calloc(2, 4);
  if (!p) return 0;
  p[2] = 1; /* BUG: out-of-bounds */
  free(p);
  return 0;
}
int calloc_ok(void) {
  int *p = calloc(2, 4);
  if (!p) return 0;
  p[1] = 1; /* SAFE: out-of-bounds, null-deref, use-after-free */
  free(p);  /* SAFE: double-free */
  return 0;
}
int realloc_null(void) {
  int *p = realloc(0, 8);
  p[1] = 1; /* BUG: null-deref */
  free(p);
  return 0;
}
int realloc_bad(void) {
  int *p = malloc(8);
  if (!p) return 0;
  int *q = realloc(p, 4);
  if (!q) return 0;
  q[1] = 1; /* BUG: out-of-bounds */
  free(q);
  return 0;
}
int realloc_stale(void) {
  int *p = malloc(8);
  if (!p) return 0;
  int *q = realloc(p, 64);
  if (!q) return 0;
  p[0] = 1; /* BUG: use-after-free */
  free(q);
  return 0;
}
/* glibc's realloc(p, 0) frees p and returns NULL. */
int realloc_zero_free(unsigned n) {
  int *p = malloc(8);
  if (!p) return 0;
  int *q = realloc(p, n);
  if (!q) {
    free(p); /* BUG: double-free */
    return 0;
  }
  free(q);
  return 0;
}
int realloc_zero_read(unsigned n) {
  int *p = malloc(8);
  if (!p) return 0;
  p[0] = 1;
  int *q = realloc(p, n);
  if (!q) return p[0]; /* BUG: use-after-free */
  free(q);
  return 0;
}
int realloc_not_zero(unsigned n) {
  int *p = malloc(8);
  if (!p || n < 8) return 0;
  p[0] = 1;
  int *q = realloc(p, n);
  if (!q) return p[0]; /* SAFE: use-after-free, out-of-bounds, null-deref */
  q[1] = 1;            /* SAFE: use-after-free, out-of-bounds, null-deref */
  free(q);             /* SAFE: double-free */
  return 0;
}
int free_twice(void) {
  int *p = malloc(4);
  free(p);
  free(p); /* BUG: double-free */
  return 0;
}
int free_then_read(void) {
  int *p = malloc(4);
  if (!p) return 0;
  *p = 1;
  free(p);
  return *p; /* BUG: use-after-free */
}
static void release(int *p) {
  free(p);
}
int free_in_callee(void) {
  int *p = malloc(4);
  if (!p) return 0;
  *p = 1;
  release(p);
  return *p; /* BUG: use-after-free */
}
int alloca_bad(void) {
  int *p = __builtin_alloca(8);
  p[2] = 1; /* BUG: out-of-bounds */
  return 0;
}
int alloca_ok(void) {
  int *p = __builtin_alloca(8);
  p[1] = 1; /* SAFE: out-of-bounds, null-deref */
  return 0;
}
int *dangling(void) {
  int x = 1;
  int *p = &x;
  return p;
}
int use_dangling(void) {
  int *p;
  {
    int x = 1;
    p = &x;
  }
  return *p; /* BUG: use-after-free */
}
static int shared = 1;
static int *const to_shared = &shared;
struct holder { int *q; };
static const struct holder holds_shared = {&shared};
void set_shared(int v) { shared = v; }
int via_const_pointer(void) {
  int a[4] = {0};
  return a[*to_shared]; /* BUG: out-of-bounds */
}
int via_const_struct(void) {
  int a[4] = {0};
  return a[*holds_shared.q]; /* BUG: out-of-bounds */
}
