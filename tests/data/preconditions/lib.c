/* IF: safe if every pointer argument points to one object of its own, or to as
   many as the integer after it says.
   BUG: not even then. SAFE: without any precondition. Out-of-bounds, null and
   use-after-free checks. No verdict may be safe on an IF or BUG line. */
#include <stdlib.h>
#include <string.h>

struct item { int n; int cells[4]; struct item *next; };
typedef struct item *itemp;
typedef struct opaque opaque;
int global_cells[4];

int field(const struct item *p) { return p->n; }                      /* IF */
int through_typedef(itemp p) { return p->cells[3]; }                  /* IF */
void out_param(int *out) { *out = 1; }                                /* IF */
int two(struct item *p, int *q) { return p->n + *q; }                 /* IF */
int local(int *p) { int a[2] = {0}; return a[1]; }                    /* SAFE */

/* A length after a pointer. */
char last(const char *b, unsigned long n) { return n ? b[n - 1] : 0; } /* IF */
int last_int(const int *b, int n) { return n > 0 ? b[n - 1] : 0; }    /* IF */
int sum3(const int *b, int n) { int s = 0;
  for (int i = 0; i < n && i < 3; i++) s += b[i] & 7;                 /* IF */
  return s; }
void two_buffers(char *d, unsigned n, const char *s, unsigned m) {
  if (n >= m && m) d[m - 1] = s[m - 1]; }                             /* IF */
int past(const int *b, int n) { return n > 0 ? b[n] : 0; }            /* BUG */
char first(const char *b, unsigned long n) { return b[0]; }           /* IF */
char empty(const char *b, unsigned long n) { return n < 5 ? b[n] : 0; } /* BUG */
int bytes(const int *b, unsigned n) { return n > 7 ? b[n / 2] : 0; }  /* IF */
int as_bytes(const char *b, unsigned n) { return n ? ((const int *)b)[n - 1] : 0; } /* BUG */
int content(const int *b, int n) { return n > 0 ? global_cells[b[0]] : 0; } /* BUG */
void swapped(char *d, unsigned n, const char *s, unsigned m) {
  if (n >= m && n) d[n - 1] = s[n - 1]; }                             /* BUG */
int flags(struct item *p, int f) { return p->cells[f]; }              /* BUG */
/* The contents are arbitrary, not zero. */
int by_content(struct item *p) { return p ? p->cells[p->n] : 0; }     /* BUG */
int index_from(const int *i) { return i ? global_cells[*i] : 0; }     /* BUG */
/* One object, not an array of them. */
int second(int *p) { return p[1]; }                                   /* BUG */
size_t length(const char *s) { return strlen(s); }                    /* BUG */
int as_int(void *p) { return *(int *)p; }                             /* BUG */
/* Pointers inside the object are arbitrary. */
int next(struct item *p) { return p->next->n; }                       /* BUG */
int inner(char **p) { return **p; }                                   /* BUG */
/* Other arguments are arbitrary. */
int at(struct item *p, int i) { return p->cells[i]; }                 /* BUG */
/* So are globals. */
struct item *current;
int from_global(int *p) { return current->n; }                        /* BUG */
int freed(struct item *p) { free(p);
  return p->n; }                                                      /* BUG */
/* A violation does not make what follows it safe. */
int after(const char *b, int i) { int s = b[1];
  return s + global_cells[i]; }                                       /* BUG */
/* Every caller is visible: judged by them, not by a precondition. */
static int hidden(struct item *p) { return p->n; }                    /* BUG */
int calls_hidden(void) { return hidden(0); }
