/* Calls through function pointers (measured on ESBMC 8.8: dropped when the
   pointer is arbitrary). Tags as in prog.c. */
typedef void (*cb_t)(void);
static int state = 0;
static void set_low(void) { state = 1; }
static void set_high(void) { state = 9; }
cb_t callbacks[2] = {set_low, set_high};
int by_parameter(cb_t f) {
  int a[4] = {0};
  state = 1;
  if (f == set_low || f == set_high) f();
  return a[state]; /* BUG */
}
static cb_t current = set_low;
void choose(int i) { current = i ? set_high : set_low; }
int by_global(void) {
  int a[4] = {0};
  state = 1;
  if (current == set_high) current();
  return a[state]; /* BUG */
}
