#ifndef AMALGAMATED_BUILD
#include "psbt.h"
#include "../keychain.h"
#include "../sensitive.h"
#include "../wallet.h"
#include "jade_assert.h"
#include "jade_wally_verify.h"
#include "util.h"

#include <string.h>

#include <wally_crypto.h>
#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_script.h>

// Ensure a taproot input/output is single-key and keypath-only
// (until taproots with scripts are supported)
static bool key_iter_is_supported_taproot(const key_iter* iter, const struct wally_map* keypaths)
{
    if (keypaths->num_items > 1) {
        return false; // More than one keypath: a multisig script-path spend
    }
    if (iter->is_input) {
        const struct wally_psbt_input* input = &iter->psbt->inputs[iter->index];
        if (input->taproot_leaf_scripts.num_items) {
            return false; // Leaf script present: a script-path spend
        }
        // TODO: use the wally merkle root accessor when it is exposed
        const uint32_t psbt_in_tap_merkle_root = 0x18; // From BIP-174
        if (wally_map_get_integer(&input->psbt_fields, psbt_in_tap_merkle_root)) {
            return false; // Merkle root present: script-path present
        }
    } else {
        const struct wally_psbt_output* output = &iter->psbt->outputs[iter->index];
        if (output->taproot_tree.num_items) {
            return false; // Taptree present: script-path present
        }
    }
    return true; // One key, no merkle root, no scripts: OK
}

static bool key_iter_init(
    const struct wally_psbt* psbt, const size_t index, const bool is_input, const bool is_private, key_iter* iter)
{
    JADE_ASSERT(psbt);
    JADE_ASSERT(index < (is_input ? psbt->num_inputs : psbt->num_outputs));
    JADE_ASSERT(iter);
    iter->psbt = psbt;
    iter->index = index;
    iter->key_index = 0;
    --iter->key_index; // Incrementing will wrap around to 0 i.e. the first key
    iter->is_input = is_input;
    iter->is_private = is_private;
    iter->is_ga_2of3_recovery_key = false;
    // We are a taproot key iterator only if we have taproot keypaths
    if (is_input) {
        iter->is_taproot = psbt->inputs[index].taproot_leaf_paths.num_items != 0;
    } else {
        iter->is_taproot = psbt->outputs[index].taproot_leaf_paths.num_items != 0;
    }
    iter->is_valid = true;
    return key_iter_next(iter);
}

bool key_iter_input_begin(const struct wally_psbt* psbt, const size_t index, key_iter* iter)
{
    return key_iter_init(psbt, index, /* is_input */ true, /* is_private */ true, iter);
}

bool key_iter_input_begin_public(const struct wally_psbt* psbt, const size_t index, key_iter* iter)
{
    return key_iter_init(psbt, index, /* is_input */ true, /* is_private */ false, iter);
}

bool key_iter_output_begin_public(const struct wally_psbt* psbt, const size_t index, key_iter* iter)
{
    return key_iter_init(psbt, index, /* is_input */ false, /* is_private */ false, iter);
}

static const struct wally_map* key_iter_get_keypaths(const key_iter* iter)
{
    JADE_ASSERT(iter && iter->is_valid);
    if (iter->is_input) {
        const struct wally_psbt_input* input = &iter->psbt->inputs[iter->index];
        return iter->is_taproot ? &input->taproot_leaf_paths : &input->keypaths;
    }
    const struct wally_psbt_output* output = &iter->psbt->outputs[iter->index];
    return iter->is_taproot ? &output->taproot_leaf_paths : &output->keypaths;
}

// If the keypaths match those of a Green 2of3 multisig subaccount, take the
// (3'/subaccount') path from the user key and derive the parent recovery key.
// Should only be called when the first keypath has been determined to
// be a non-main account Green server key, and when 3 keypaths are present.
static bool key_iter_get_green_2of3_recovery_key(const key_iter* iter, const struct wally_map* keypaths,
    struct ext_key* recovery_hdkey, const uint32_t server_subaccount)
{
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(keypaths);
    JADE_ASSERT(recovery_hdkey);
    JADE_ASSERT(server_subaccount != 0); // Must not be called for the main account
    uint32_t path[GA_USER_PATH_MAX_LEN];
    const size_t start_idx = 1; // Ignore the Green server key at key index 0
    for (size_t index = start_idx; index < keypaths->num_items; ++index) {
        size_t path_len = 0;
        int ret = wally_map_keypath_get_item_path(keypaths, index, path, sizeof(path) / sizeof(path[0]), &path_len);
        JADE_WALLY_VERIFY(ret);
        uint32_t subaccount = 0;
        if (!is_potential_green_user_path(path, path_len, &subaccount) || subaccount != server_subaccount) {
            continue; // Didn't find a user key matching the servers subaccount key
        }
        // Keypath looks like the user key in a 2of3 (m/3'/subaccount'/1/pointer)
        // Use the first 2 elements (m/3'/subaccount') to derive a candidate parent recovery key
        ret = bip32_key_from_parent_path(&keychain_get()->xpriv, path, 2, BIP32_FLAG_KEY_PRIVATE, recovery_hdkey);
        return ret == WALLY_OK;
    }

    return false;
}

bool key_iter_next(key_iter* iter)
{
    const struct wally_map* keypaths = key_iter_get_keypaths(iter);
    size_t found_index;
    ++iter->key_index;
    if (iter->is_taproot && !iter->key_index) {
        // First iteration: validate
        iter->is_valid = key_iter_is_supported_taproot(iter, keypaths);
    }
    if (iter->is_valid) {
        int ret;
        typedef int (*get_bip32_key_fn)(
            const struct wally_map*, size_t, const struct ext_key*, struct ext_key*, size_t*);
        get_bip32_key_fn get_key
            = iter->is_private ? wally_map_keypath_get_bip32_key_from : wally_map_keypath_get_bip32_public_key_from;

        ret = get_key(keypaths, iter->key_index, &keychain_get()->xpriv, &iter->hdkey, &found_index);
        JADE_WALLY_VERIFY(ret);
        if (found_index == 0 && key_iter_get_num_keys(iter) == 3) {
            // Didn't match any of the 3 keys present: check Green 2of3 parent recovery key
            size_t path_len = 0;
            uint32_t path[MAX_GASERVICE_PATH_LEN];
            ret = wally_map_keypath_get_item_path(keypaths, 0, path, sizeof(path) / sizeof(path[0]), &path_len);
            JADE_WALLY_VERIFY(ret);
            uint32_t server_subaccount = 0;
            if (is_potential_green_server_path(path, path_len, &server_subaccount) && server_subaccount != 0) {
                // First key looks like a Green server key for a non-main account.
                // Derive a recovery key using the user key path and attempt to match it.
                struct ext_key recovery_hdkey;
                SENSITIVE_PUSH(&recovery_hdkey, sizeof(recovery_hdkey));
                if (key_iter_get_green_2of3_recovery_key(iter, keypaths, &recovery_hdkey, server_subaccount)) {
                    ret = get_key(keypaths, iter->key_index, &recovery_hdkey, &iter->hdkey, &found_index);
                    if (ret == WALLY_OK && found_index) {
                        // Mark this as a potential recovery key subject to future script validation
                        iter->is_ga_2of3_recovery_key = true;
                    }
                }
                SENSITIVE_POP(&recovery_hdkey);
            }
        }
        if (found_index) {
            iter->is_valid = true; // Found
            iter->key_index = found_index - 1; // Adjust to 0-based index
        } else {
            iter->is_valid = false; // Not found
        }
    }
    return iter->is_valid;
}

size_t key_iter_get_num_keys(const key_iter* iter)
{
    const struct wally_map* keypaths = key_iter_get_keypaths(iter);
    return keypaths->num_items;
}

bool key_iter_contains_pubkey(const key_iter* iter, const uint8_t* pubkey, const size_t pubkey_len)
{
    const struct wally_map* keypaths = key_iter_get_keypaths(iter);
    size_t written;
    const int ret = wally_map_find(keypaths, pubkey, pubkey_len, &written);
    return ret == WALLY_OK && written != 0;
}

bool key_iter_get_pubkey_at(const key_iter* iter, const size_t key_index, uint8_t* pubkey, const size_t pubkey_len)
{
    const struct wally_map* keypaths = key_iter_get_keypaths(iter);
    size_t written;
    const int ret = wally_map_get_item_key(keypaths, key_index, pubkey, pubkey_len, &written);
    // written must exactly match pubkey_len, so that we only match
    // compressed/uncompressed pubkeys depending on the callers intent
    return ret == WALLY_OK && written == pubkey_len;
}

void key_iter_get_fingerprint_at(
    const key_iter* iter, const size_t key_index, uint8_t* fingerprint, const size_t fingerprint_len)
{
    const struct wally_map* keypaths = key_iter_get_keypaths(iter);
    const int ret = wally_map_keypath_get_item_fingerprint(keypaths, key_index, fingerprint, fingerprint_len);
    JADE_WALLY_VERIFY(ret);
}

bool key_iter_get_path_at(
    const key_iter* iter, const size_t key_index, uint32_t* path, const size_t path_len, size_t* written)
{
    const struct wally_map* keypaths = key_iter_get_keypaths(iter);
    const int ret = wally_map_keypath_get_item_path(keypaths, key_index, path, path_len, written);
    return ret == WALLY_OK && *written <= path_len;
}

bool key_iter_get_path(const key_iter* iter, uint32_t* path, const size_t path_len, size_t* written)
{
    return key_iter_get_path_at(iter, iter->key_index, path, path_len, written);
}

// Whether a script contains a key hash, ie. a miniscript pk_h/pkh:
// OP_DUP OP_HASH160 <20 byte hash> OP_EQUALVERIFY
// A match inside other pushed data is possible, but harmless to the caller.
static bool script_has_key_hash(const uint8_t* script, const size_t script_len)
{
    const uint8_t prefix[] = { OP_DUP, OP_HASH160, HASH160_LEN };
    const size_t pattern_len = sizeof(prefix) + HASH160_LEN + 1;
    for (size_t i = 0; i + pattern_len <= script_len; ++i) {
        if (!memcmp(script + i, prefix, sizeof(prefix)) && script[i + pattern_len - 1] == OP_EQUALVERIFY) {
            return true;
        }
    }
    return false;
}

// Whether any of the scripts an input carries contains a key hash
static bool input_has_key_hash(const struct wally_psbt_input* input)
{
    // The field types of the redeem script and witness script, from BIP-174
    const uint32_t script_types[] = { 0x04, 0x05 };
    for (size_t i = 0; i < sizeof(script_types) / sizeof(script_types[0]); ++i) {
        const struct wally_map_item* const item = wally_map_get_integer(&input->psbt_fields, script_types[i]);
        if (item && script_has_key_hash(item->value, item->value_len)) {
            return true;
        }
    }
    for (size_t i = 0; i < input->taproot_leaf_scripts.num_items; ++i) {
        const struct wally_map_item* const leaf = &input->taproot_leaf_scripts.items[i];
        if (script_has_key_hash(leaf->value, leaf->value_len)) {
            return true;
        }
    }
    return false;
}

void psbt_trim(struct wally_psbt* psbt)
{
    JADE_ASSERT(psbt);

    size_t is_elements = 0;
    JADE_WALLY_VERIFY(wally_psbt_is_elements(psbt, &is_elements));
    if (is_elements) {
        return; // Liquid: PSETs are returned as given
    }

    JADE_WALLY_VERIFY(wally_map_clear(&psbt->global_xpubs));

    for (size_t i = 0; i < psbt->num_inputs; ++i) {
        struct wally_psbt_input* const input = &psbt->inputs[i];
        if (input->witness_utxo) {
            // The previous tx only proves the amount to a signer. It is kept
            // where it is the only description of the output being spent.
            JADE_WALLY_VERIFY(wally_psbt_input_set_utxo(input, NULL));
        }
        JADE_WALLY_VERIFY(wally_psbt_input_set_taproot_internal_key(input, NULL, 0));
        if (!input_has_key_hash(input)) {
            // The key origins are only used to find the keys to sign with.
            // They are kept where a script has a key hash, as they are then
            // also where a finalizer finds the public key that it is for.
            JADE_WALLY_VERIFY(wally_map_clear(&input->keypaths));
            JADE_WALLY_VERIFY(wally_map_clear(&input->taproot_leaf_hashes));
            JADE_WALLY_VERIFY(wally_map_clear(&input->taproot_leaf_paths));
        }
    }

    for (size_t i = 0; i < psbt->num_outputs; ++i) {
        // Everything here only lets a signer identify the output
        struct wally_psbt_output* const output = &psbt->outputs[i];
        JADE_WALLY_VERIFY(wally_psbt_output_set_redeem_script(output, NULL, 0));
        JADE_WALLY_VERIFY(wally_psbt_output_set_witness_script(output, NULL, 0));
        JADE_WALLY_VERIFY(wally_psbt_output_set_taproot_internal_key(output, NULL, 0));
        JADE_WALLY_VERIFY(wally_map_clear(&output->taproot_tree));
        JADE_WALLY_VERIFY(wally_map_clear(&output->keypaths));
        JADE_WALLY_VERIFY(wally_map_clear(&output->taproot_leaf_hashes));
        JADE_WALLY_VERIFY(wally_map_clear(&output->taproot_leaf_paths));
    }
}
#endif // AMALGAMATED_BUILD
