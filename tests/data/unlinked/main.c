/* `last` lives in a unit no reachable function is in, so replay does not link
 * it. The program is correct: any crash here comes from the missing unit. */
extern const int last;
extern int elsewhere(int x);
int unreached(int x) { return elsewhere(x); }
int lookup(void) {
  int values[4] = {1, 2, 3, 4};
  return values[last & 7];
}
int main(void) { return lookup() * 0; }
