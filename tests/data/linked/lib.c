#include "lib.h"
static int t[4];
int shared = 1;
static int hidden = 1;
int *const to_hidden = &hidden;
void set_hidden(int v) { hidden = v; }
int at(int i) { return t[i]; }                                  /* OPEN */
int at_shared(void) { return t[shared]; }                       /* OPEN */
int read_view(const struct view *v, int i) { return v->p[i]; }  /* OPEN */
