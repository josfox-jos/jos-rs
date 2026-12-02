#ifndef LIBJOS_H
#define LIBJOS_H

#ifdef __cplusplus
extern "C" {
#endif

/* Compute art_<sha256> content identifier of a UTF-8 string. Free with jos_string_free(). */
char *jos_art_id_from_str(const char *input);

/* Seal a .jos 2.0 intention atom into canonical RFC 8785 JCS JSON. Free with jos_string_free(). */
char *jos_seal_atom_json(const char *name, const char *objective);

/* Free a heap-allocated C string returned by libjos. */
void jos_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* LIBJOS_H */
