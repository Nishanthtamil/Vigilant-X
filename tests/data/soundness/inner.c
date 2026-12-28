/* Arrays inside larger objects: outside the array is not outside the object.
   UBSan (-fsanitize=bounds) reports each BUG. */
struct pair {
  char b[4];
  char tail[60];
};

int member(void) {
  struct pair p = {{0}, {0}};
  int i = 20;
  return p.b[i];      /* BUG: out-of-bounds */
}
int member_of_pointer(struct pair *p) {
  int i = 20;
  return p->b[i];     /* BUG: out-of-bounds */
}
int last_member(int i) {
  struct pair p = {{0}, {0}};
  if (i < -1 || i > 3) return 0;
  return p.tail[i];   /* BUG: out-of-bounds */
}
int inner_row(void) {
  int m[4][4] = {{0}};
  int i = 9;
  return m[0][i];     /* BUG: out-of-bounds */
}
int made_up_for(void) {
  int m[4][4] = {{0}};
  int i = 4, j = -1;
  return m[i][j];     /* BUG: out-of-bounds */
}
int member_of_element(void) {
  struct pair p[3] = {{{0}, {0}}};
  int i = 1, j = 70;
  return p[i].b[j];   /* BUG: out-of-bounds */
}
int constant_too_far(void) {
  struct pair p = {{0}, {0}};
  return p.b[4];      /* BUG: out-of-bounds */
}
int constant(void) {
  struct pair p = {{0}, {0}};
  return p.b[3];      /* SAFE: out-of-bounds */
}
int inside(int i) {
  struct pair p[3] = {{{0}, {0}}};
  if (i < 0 || i > 2) return 0;
  return p[i].b[i];   /* SAFE: out-of-bounds */
}
