/* Varcha worker for the mishegos differential fuzzer. See README.md.
   Decodes the first x86-64 instruction of each input through the C ABI
   with the default profile, or with STRICT_ENCODING when built with
   -DVARCHA_STRICT=1. A complete record is S_SUCCESS with its length and
   Intel text. Structural records (unavailable, INVALID_LOCK or
   INVALID_ENCODING) are what the default decoder returns, so they are also
   S_SUCCESS, with a trailing " ;varcha:" marker that names the reasons.
   Truncated input is S_PARTIAL. Every rejection is S_FAILURE, with the
   Varcha status as text. */
#include <varcha.h>
#include <stdio.h>
#include <stdlib.h>

#include "worker.h"

#ifndef VARCHA_STRICT
#define VARCHA_STRICT 0
#endif

#if VARCHA_STRICT
char *worker_name = "varcha-strict";
#else
char *worker_name = "varcha";
#endif

static va_profile profile;
static va_x86_format_options intel;

/* Finds an x86 profile option by its va_option_at name. */
static uint64_t option(const char *want) {
  va_name name;
  uint64_t bit;
  size_t want_len = strlen(want);
  for (size_t i = 0; va_option_at(VA_X86, i, &name, &bit) == VA_OK; i++) {
    if (name.len == want_len && memcmp(name.data, want, want_len) == 0) {
      return bit;
    }
  }
  errx(1, "varcha: no x86 option %s", want);
}

void worker_ctor() {
  if (va_version() != VA_ABI_VERSION) {
    errx(1, "varcha: ABI %u, header %u", va_version(), VA_ABI_VERSION);
  }
  if (va_default(VA_X86, &profile) != VA_OK) {
    errx(1, "varcha: va_default");
  }
  profile.mode = 64;
  if (VARCHA_STRICT) {
    profile.options |= option("strict-encoding");
  }
  if (va_check_profile(profile) != VA_OK) {
    errx(1, "varcha: profile");
  }
  intel.size = sizeof(intel);
  if (va_x86_format_defaults(VA_INTEL, &intel) != VA_OK) {
    errx(1, "varcha: va_x86_format_defaults");
  }
}

static const char *status_name(int32_t rc) {
  switch (rc) {
  case VA_TRUNCATED:
    return "truncated";
  case VA_INVALID:
    return "invalid";
  case VA_UNSUPPORTED:
    return "unsupported";
  case VA_OPERAND:
    return "operand";
  case VA_END:
    return "end";
  default:
    return NULL;
  }
}

static void text(decode_result *result, const char *s) {
  int n = snprintf(result->result, MISHEGOS_DEC_MAXLEN, "%s", s);
  result->len = n < 0 ? 0 : (n >= MISHEGOS_DEC_MAXLEN ? MISHEGOS_DEC_MAXLEN - 1 : n);
}

void try_decode(decode_result *result, uint8_t *raw_insn, uint8_t length) {
  va_cursor at = {0};
  va_x86_inst inst;
  size_t written = 0, needed = 0;
  int32_t rc = va_x86_decode(profile, raw_insn, length, 1, &at, &inst, sizeof(inst), 1, &written,
                             &needed);
  if (rc != VA_OK || written != 1) {
    const char *name = status_name(rc);
    if (name == NULL) {
      errx(1, "varcha: va_x86_decode returned %d", rc);
    }
    result->status = rc == VA_TRUNCATED ? S_PARTIAL : S_FAILURE;
    text(result, name);
    return;
  }

  va_x86_header h;
  if (va_x86_inst_header(&inst, &h) != VA_OK) {
    errx(1, "varcha: va_x86_inst_header");
  }

  /* Keep room for the structural marker. */
  char *out = result->result;
  size_t cap = MISHEGOS_DEC_MAXLEN - 64;
  size_t n = 0;
  rc = va_x86_inst_format_with(&inst, raw_insn, h.len, &intel, (uint8_t *)out, cap, &n);
  if (rc == VA_CAPACITY) {
    n = cap;
  } else if (rc != VA_OK) {
    n = (size_t)snprintf(out, cap, "<format %d>", rc);
  }

  int lock = (h.modifiers & VA_X86_INVALID_LOCK) != 0;
  int encoding = (h.modifiers & VA_X86_MOD_INVALID_ENCODING) != 0;
  if (!h.available || lock || encoding) {
    int m = snprintf(out + n, MISHEGOS_DEC_MAXLEN - n, " ;varcha:%s%s%s",
                     h.available ? "" : "unavailable,", lock ? "invalid-lock," : "",
                     encoding ? "invalid-encoding," : "");
    n += (size_t)m - 1; /* drop the trailing comma */
    out[n] = '\0';
  }

  result->status = S_SUCCESS;
  result->ndecoded = h.len;
  result->len = (uint16_t)n;
}
