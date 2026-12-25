/* expat: parse the bytes in one piece, in two, and through XML_GetBuffer, with
 * handlers, namespaces and external entities. */
#include <stdint.h>
#include <string.h>
#include "expat.h"

static void XMLCALL start(void *u, const XML_Char *n, const XML_Char **a) { (void)u; (void)n; (void)a; }
static void XMLCALL end(void *u, const XML_Char *n) { (void)u; (void)n; }
static void XMLCALL text(void *u, const XML_Char *s, int n) { (void)u; (void)s; (void)n; }
static void XMLCALL element(void *u, const XML_Char *n, XML_Content *m) {
  (void)n;
  XML_FreeContentModel((XML_Parser)u, m);
}
static int XMLCALL external(XML_Parser p, const XML_Char *context, const XML_Char *base,
                            const XML_Char *system, const XML_Char *public_id) {
  static const char dtd[] = "<!ELEMENT a (b|c)*><!ATTLIST a x CDATA 'y'>";
  (void)base; (void)system; (void)public_id;
  XML_Parser e = XML_ExternalEntityParserCreate(p, context, NULL);
  if (!e) return 0;
  int ok = XML_Parse(e, dtd, sizeof dtd - 1, 1) != XML_STATUS_ERROR;
  XML_ParserFree(e);
  return ok;
}

static void run(XML_Parser p, const uint8_t *data, int size, int mode) {
  if (!p) return;
  XML_SetHashSalt(p, 1);
  XML_SetUserData(p, p);
  XML_SetElementHandler(p, start, end);
  XML_SetCharacterDataHandler(p, text);
  XML_SetElementDeclHandler(p, element);
  XML_SetParamEntityParsing(p, XML_PARAM_ENTITY_PARSING_ALWAYS);
  XML_SetExternalEntityRefHandler(p, external);
  if (mode == 0) {
    XML_Parse(p, (const char *)data, size, 1);
  } else if (mode == 1) {
    if (XML_Parse(p, (const char *)data, size / 2, 0) != XML_STATUS_ERROR)
      XML_Parse(p, (const char *)data + size / 2, size - size / 2, 1);
  } else {
    void *b = XML_GetBuffer(p, size);
    if (b) {
      memcpy(b, data, (size_t)size);
      XML_ParseBuffer(p, size, 1);
    }
  }
  XML_GetCurrentLineNumber(p);
  XML_GetCurrentColumnNumber(p);
  XML_ParserFree(p);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  for (int mode = 0; mode < 3; mode++) {
    run(XML_ParserCreate(NULL), data, (int)size, mode);
    run(XML_ParserCreateNS(NULL, '!'), data, (int)size, mode);
  }
  return 0;
}
