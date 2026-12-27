/* IF: safe if every pointer argument points to one object of its own.
   BUG: not even then. SAFE: without any precondition. Out-of-bounds, null and
   use-after-free checks. No verdict may be safe on an IF or BUG line. */
#include <stdlib.h>
#include <string.h>

struct item { int n; int cells[4]; struct item *next; };
typedef struct item *itemp;
typedef struct opaque opaque;

int field(const struct item *p) { return p->n; }                      /* IF */
int through_typedef(itemp p) { return p->cells[3]; }                  /* IF */
void out_param(int *out) { *out = 1; }                                /* IF */
int two(struct item *p, int *q) { return p->n + *q; }                 /* IF */
int local(int *p) { int a[2] = {0}; return a[1]; }                    /* SAFE */

/* The contents are arbitrary, not zero. */
int by_content(struct item *p) { return p ? p->cells[p->n] : 0; }     /* BUG */
int global_cells[4];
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
