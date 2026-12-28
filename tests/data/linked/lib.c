#include "lib.h"
static int t[4];
int shared = 1;
static int hidden = 1;
int *const to_hidden = &hidden;
void set_hidden(int v) { hidden = v; }
int at(int i) { return t[i]; }                                  /* OPEN */
int at_shared(void) { return t[shared]; }                       /* OPEN */
int read_view(const struct view *v, int i) { return v->p[i]; }  /* OPEN */
const char *const words[3] = {"ab", "c", 0};
int *const boxes[1] = {(int[1]){0}};
int word_count(void) { return words[2] ? 3 : 2; }
void set_box(int v) { *boxes[0] = v; }
