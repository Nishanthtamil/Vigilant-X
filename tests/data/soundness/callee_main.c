/* The same from `main`, where calls through pointers are otherwise allowed. The
 * type of `jump` is used nowhere else in the corpus: any address-taken function
 * of the same type counts as a target, and one in another file blocks proofs. */
static int where;
static short jump(short to, char **unused) { where = to; return to; }

int main(int argc, char **argv) {
  int a[2] = {0};
  ((void)argc, jump)(5, argv);
  return a[where]; /* BUG: out-of-bounds */
}
