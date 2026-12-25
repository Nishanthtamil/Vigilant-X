/* Calls the public API as documented: a writable, NUL-terminated string of
 * arbitrary characters. */
#include "cJSON.h"
extern char __VERIFIER_nondet_char(void);
int main(void) {
  char text[6];
  for (int i = 0; i < 5; i++) text[i] = __VERIFIER_nondet_char();
  text[5] = 0;
  cJSON_Minify(text);
  return 0;
}
