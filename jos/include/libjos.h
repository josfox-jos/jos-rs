#ifndef JOS_RS_FFI_H
#define JOS_RS_FFI_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define JOS_OK 0
#define JOS_E_NULL 1
#define JOS_E_UTF8 2
#define JOS_E_INVALID_JSON 3
#define JOS_E_INVALID_SCHEMA 4
#define JOS_E_INTEGRITY 5
#define JOS_E_BUFFER_TOO_SMALL 6
#define JOS_E_INTERNAL 7
#define JOS_E_LIMIT 8
typedef int32_t jos_status_t;
/* Legacy raw-byte hash up to first NUL. Results are Rust-owned and must be freed once. */
char *jos_art_id_from_str(const char *input);
char *jos_seal_atom_json(const char *name, const char *objective);
/* Verifies content hash, not publisher identity or execution authorization. */
char *jos_verify_atom_json(const char *doc_json);
/* NULL is allowed. Never call free/delete, change length, or free twice. */
void jos_string_free(char *ptr);
/* Same contract as C99: explicit UTF-8 bytes, no overlap, required includes NUL.
 * NULL/0 output is a size query. Error leaves outputs empty except required on BUFFER_TOO_SMALL. */
jos_status_t jos_seal_atom_utf8(const uint8_t *name, size_t name_len,
    const uint8_t *objective, size_t objective_len, char *out_json,
    size_t cap, size_t *required, char out_art[69]);
#ifdef __cplusplus
}
#endif
#endif
