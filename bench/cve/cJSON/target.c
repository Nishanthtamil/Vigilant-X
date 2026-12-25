/* cJSON: the first line is a document, the rest a JSON pointer and a patch. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"
#include "cJSON_Utils.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char *text = malloc(size + 1);
  if (!text) return 0;
  memcpy(text, data, size);
  text[size] = 0;
  char *rest = strchr(text, '\n');
  if (rest) *rest++ = 0;
  cJSON *document = cJSON_Parse(text);
  if (document && rest) {
    cJSONUtils_GetPointer(document, rest);
    cJSON *patch = cJSON_Parse(rest);
    if (patch) {
      cJSONUtils_ApplyPatches(document, patch);
      cJSON_Delete(cJSONUtils_GeneratePatches(document, patch));
      cJSON_Delete(patch);
    }
  }
  free(cJSON_Print(document));
  cJSON_Delete(document);
  cJSON_Delete(cJSON_ParseWithLength((const char *)data, size));
  free(text);
  return 0;
}
