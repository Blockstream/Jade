#ifndef PSBT_H_
#define PSBT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_bip32.h>

#include "../jade_assert.h"

struct wally_psbt;

/* An iterator for keypaths in a PSBT input or output.
 * The iterator holds the privately-derived key that corresponds to the
 * public keys it iterates, so use of this struct must be wrapped with
 * SENSITIVE_PUSH/SENSITIVE_POP.
 */
typedef struct key_iter_t {
    struct ext_key hdkey;
    const struct wally_psbt* psbt;
    size_t index;
    size_t key_index;
    bool is_input;
    bool is_private;
    bool is_taproot;
    bool is_valid;
    bool is_ga_2of3_recovery_key;
} key_iter;

// Initialize a key iterator for the `index`th PSBT input
bool key_iter_input_begin(const struct wally_psbt* psbt, size_t index, key_iter* iter);

// Initialize a public key iterator for the `index`th PSBT input
bool key_iter_input_begin_public(const struct wally_psbt* psbt, size_t index, key_iter* iter);

// Initialize a public key iterator for the `index`th PSBT output
bool key_iter_output_begin_public(const struct wally_psbt* psbt, size_t index, key_iter* iter);

/* Advance a key iterator.
 * `is_valid` is set to true if a key was found, false otherwise.
 * When `is_valid` is true:
 *   - `hdkey` holds the privately derived key matching the found pubkey.
 *   - `key_index` holds the index of the key in the relevant keypath.
 */
bool key_iter_next(key_iter* iter);

// Get the path to the key the iterator current points to
WARN_UNUSED_RESULT bool key_iter_get_path(const key_iter* iter, uint32_t* path, size_t path_len, size_t* written);

// Get the number of keys in the keypaths the iterator current points to
size_t key_iter_get_num_keys(const key_iter* iter);

// Returns true if the keypaths the iterator current points to contain `pubkey`
bool key_iter_contains_pubkey(const key_iter* iter, const uint8_t* pubkey, size_t pubkey_len);

// Get the public key of the `key_index`th key in the keypath the iterator current points to
WARN_UNUSED_RESULT bool key_iter_get_pubkey_at(
    const key_iter* iter, size_t key_index, uint8_t* pubkey, size_t pubkey_len);

// Get the fingerprint of the `key_index`th key in the keypath the iterator current points to
void key_iter_get_fingerprint_at(const key_iter* iter, size_t key_index, uint8_t* fingerprint, size_t fingerprint_len);

// Get the path to the `key_index`th key in the keypath the iterator current points to
WARN_UNUSED_RESULT bool key_iter_get_path_at(
    const key_iter* iter, size_t key_index, uint32_t* path, size_t path_len, size_t* written);

/* Reduce the size of a PSBT that is being returned to the app that created it.
 * Removes what only a signer needs, all of which the creator already holds:
 *   - previous txs, for inputs that also have a witness utxo
 *   - bip32 derivations and taproot internal keys
 *   - global xpubs
 *   - output redeem/witness scripts and taproot trees
 * The tx, its signatures and everything needed to finalize it are kept, so the
 * result can be finalized as-is or combined with the original. That includes
 * the bip32 derivations of an input whose scripts contain a key hash, as a
 * finalizer needs the public key the hash is for.
 * PSETs are left unchanged.
 */
void psbt_trim(struct wally_psbt* psbt);

#endif /* PSBT_H_ */
