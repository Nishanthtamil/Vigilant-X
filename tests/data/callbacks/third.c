#include "lib.h"
void *new_block(stream *s, unsigned n) { return s ? ALLOC(s, n, 1) : 0; }
