/* Checks across units (tests/test_escalate_integration.py). Tags as in ../escalate. */
#include "lib.h"
int local(void) { int a[4] = {0}; return a[at(3) & 3]; }        /* OPEN */
int viewed(void) {
  int a[4] = {0};
  struct view v = {a, 4};
  return a[read_view(&v, 1) & 3];                               /* SAFE */
}
int by_hidden(void) { int a[4] = {0}; at(1); return a[*to_hidden]; } /* BUG */
int by_shared(void) { int a[4] = {0}; at(1); return a[shared]; } /* BUG */
/* A table of literals keeps its value; one that points to a variable does not. */
int by_word(void) { word_count(); return words[0][1]; }                /* SAFE */
int past_word(void) { word_count(); return words[1][2]; }              /* BUG */
int by_no_word(void) { int a[1] = {0}; word_count(); return a[words[2] ? 0 : 1]; } /* BUG */
int by_box(void) { int a[4] = {0}; at(1); return a[*boxes[0]]; } /* BUG */
int main(void) {
  int a[4] = {0};
  struct view v = {a, 4};
  shared = 2;
  return a[at_shared() & 3] + read_view(&v, 3) + local();   /* SAFE */
}
