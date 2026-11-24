#ifndef AMALGAMATED_BUILD
#include "../button_events.h"
#include "../descriptor.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../multisig.h"
#include "../process.h"
#include "../sensitive.h"
#include "../storage.h"
#include "../ui/sign_tx.h"
#include "../utils/cbor_rpc.h"
#include "../utils/event.h"
#include "../utils/malloc_ext.h"
#include "../utils/psbt.h"
#include "../utils/temporary_stack.h"
#include "../utils/util.h"
#include "../utils/wally_ext.h"
#include "../wallet.h"

#include <sodium/utils.h>

#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_script.h>

#include "sign_utils.h"

// From https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
static const uint8_t PSBT_MAGIC_PREFIX[5] = { 0x70, 0x73, 0x62, 0x74, 0xFF }; // 'psbt' + 0xff
static const uint8_t PSET_MAGIC_PREFIX[5] = { 0x70, 0x73, 0x65, 0x74, 0xFF }; // 'pset' + 0xff

// Cache what type of inputs we are signing
#define PSBT_SIGNING_SINGLESIG 0x1
#define PSBT_SIGNING_MULTISIG 0x2
#define PSBT_SIGNING_GREEN_MULTISIG 0x4

// Also if just one multisig record used for all signing inputs
#define PSBT_SIGNING_SINGLE_MULTISIG_RECORD 0x10
#define PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED 0x20

#define PSBT_OUT_CHUNK_SIZE (MAX_OUTPUT_MSG_SIZE - 64)

// Check if the input corresponds to a green multisig input.
// If identified as a Green input here, additional validation is done later.
// NOTE: For 2of3 multisig inputs, if the users recovery path is a full path
//       (from the root of the recovery mnemonic's key) instead of the path
//       from the first parent key (m/3'/subaccount'), then this logic cannot
//       determine which key is the user key vs the recovery key and so will
//       return false. Signing still works correctly, but the additional
//       validation is skipped as the tx is treated as non-Green standard 2of3.
//       The Green wallets based on gdk provide the short path for 2of3 PSBTs.
static bool is_green_multisig_signers(const network_t network_id, const key_iter* iter, struct ext_key* recovery_hdkey)
{
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(iter && iter->is_valid);

    const size_t num_keys = key_iter_get_num_keys(iter);
    if (num_keys != 2 && num_keys != 3) {
        // Green multisig is 2of2 or 2of3 only
        return false;
    }

    uint8_t wallet_fingerprint[BIP32_KEY_FINGERPRINT_LEN];
    wallet_get_fingerprint(wallet_fingerprint, sizeof(wallet_fingerprint));

    uint8_t ga_fingerprint[BIP32_KEY_FINGERPRINT_LEN];
    if (!wallet_get_gaservice_fingerprint(network_id, ga_fingerprint, sizeof(ga_fingerprint))) {
        // Can't get ga-signer for network
        return false;
    }

    uint32_t path[GA_USER_PATH_MAX_LEN], user_path[GA_USER_PATH_MAX_LEN];
    uint32_t ga_path[MAX_GASERVICE_PATH_LEN], recovery_path[GA_RECOVERY_PATH_LEN];
    size_t path_len = 0, user_path_len = 0, ga_path_len = 0, recovery_path_len = 0;
    for (size_t ikey = 0; ikey < num_keys; ++ikey) {
        uint8_t key_fingerprint[BIP32_KEY_FINGERPRINT_LEN];
        key_iter_get_fingerprint_at(iter, ikey, key_fingerprint, sizeof(key_fingerprint));

        if (!memcmp(key_fingerprint, ga_fingerprint, sizeof(key_fingerprint))) {
            // Appears to be the Green service signer
            if (ga_path_len || !key_iter_get_path_at(iter, ikey, ga_path, MAX_GASERVICE_PATH_LEN, &ga_path_len)) {
                // Seen ga service signer already or path too long
                return false;
            }
            continue; // Check next key
        }
        if (!memcmp(key_fingerprint, wallet_fingerprint, sizeof(key_fingerprint))) {
            // Appears to be our signer, matching either user or recovery key
            if (num_keys == 3 && iter->is_ga_2of3_recovery_key && path_len == GA_RECOVERY_PATH_LEN
                && (recovery_path_len
                    || !key_iter_get_path_at(iter, ikey, recovery_path, GA_RECOVERY_PATH_LEN, &recovery_path_len))) {
                // Seen 2of3 recovery signer already or path too long
                return false;
            }
            if (user_path_len || !key_iter_get_path_at(iter, ikey, user_path, GA_USER_PATH_MAX_LEN, &user_path_len)) {
                // Seen user signer already or path too long
                return false;
            }
            continue; // Check next key
        }
        if (num_keys != 3 || !key_iter_get_path_at(iter, ikey, path, GA_USER_PATH_MAX_LEN, &path_len)) {
            // Can't be a 2of3 recovery key
            return false;
        }
        // At this point, the key is either:
        // - A user key which does not belong to our wallet, or
        // - A 2of3 recovery key potentially for our wallet, or
        // - An unknown key (and thus not a Green multisig).
        uint32_t user_subaccount = 0;
        if (iter->is_ga_2of3_recovery_key && !user_path_len
            && is_potential_green_user_path(path, path_len, &user_subaccount)) {
            // Appears to be a user key path (that is not for our wallet)
            user_path_len = path_len;
            memcpy(user_path, path, path_len * sizeof(path[0]));
            continue; // Check next key
        }
        if (!recovery_path_len && is_potential_green_recovery_path(path, path_len)) {
            // Appears to be a recovery key path
            recovery_path_len = path_len;
            memcpy(recovery_path, path, path_len * sizeof(path[0]));

            if (recovery_hdkey) {
                // Return the recovery pubkey to the caller.
                // NOTE: only compressed pubkeys are expected/supported.
                if (!key_iter_get_pubkey_at(iter, ikey, recovery_hdkey->pub_key, sizeof(recovery_hdkey->pub_key))) {
                    JADE_LOGE("Error fetching ga-multisig 2of3 recovery key");
                    return false;
                }
            }
            continue; // Check next key
        }
        // Seen a signer already or unknown path format
        return false;
    }

    // Check we found the expected paths
    if (!user_path_len || !ga_path_len || (num_keys == 3 && !recovery_path_len)) {
        return false;
    }

    // Check final path elements identical
    const uint32_t user_ptr = user_path[user_path_len - 1];
    if (ga_path[ga_path_len - 1] != user_ptr || (num_keys == 3 && recovery_path[recovery_path_len - 1] != user_ptr)) {
        return false;
    }

    if (num_keys == 3 && iter->is_ga_2of3_recovery_key) {
        // Wallet is the recovery signer. Skip the ga-service path check below
        // because we do not have the user key required for calculating the
        // exact Green backend path. Note we have already verified the general
        // form of the path when iter->is_ga_2of3_recovery_key was set.
        return true;
    }

    // Check the Green backend service path matches
    uint32_t expected_ga_path[MAX_GASERVICE_PATH_LEN];
    size_t expected_ga_path_len = 0;
    if (!wallet_get_gaservice_path(
            user_path, user_path_len, expected_ga_path, MAX_GASERVICE_PATH_LEN, &expected_ga_path_len)) {
        // Can't get ga-service path for given user path
        return false;
    }

    // If the backend path matches then this is a Green multisig
    return ga_path_len == expected_ga_path_len
        && !sodium_memcmp(expected_ga_path, ga_path, ga_path_len * sizeof(ga_path[0]));
}

// Generate a green-multisig script, and compare it to the target script provided.
// Returns true if the generated script matches the target script.
static bool verify_ga_script_matches(const network_t network_id, const struct ext_key* user_key,
    const struct ext_key* recovery_key, const uint32_t* path, const size_t path_len, const uint8_t* target_script,
    const size_t target_script_len)
{
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(path);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    uint32_t csv_blocks = 0;
    // NOTE: 2of3 csv not supported, so we don't check for it if we have a recovery key
    if (recovery_key) {
        // 2of2: fetch the number of csv blocks if this is a csv script
        int ret = wally_scriptpubkey_csv_blocks_from_csv_2of2_then_1(target_script, target_script_len, &csv_blocks);
        if (ret == WALLY_OK && !network_is_known_csv_blocks(network_id, csv_blocks)) {
            return false; // csv script with an invalid csv_blocks
        }
    }

    // Generate and match the script, either csv, or legacy if csv_blocks is 0
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient

    if (!wallet_build_ga_script_ex(network_id, user_key, recovery_key, csv_blocks, path, path_len, trial_script,
            sizeof(trial_script), &trial_script_len)) {
        // Failed to build script
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(target_script, trial_script, trial_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Helper to generate a singlesig script of the given type with the pubkey given, and
// compare it to the target script provided.
// Returns true if the generated script matches the target script.
static bool verify_singlesig_script_matches(const network_t network_id, const script_variant_t script_variant,
    const struct ext_key* hdkey, const uint8_t* target_script, const size_t target_script_len)
{
    JADE_ASSERT(is_singlesig(script_variant));
    JADE_ASSERT(hdkey);
    JADE_ASSERT(target_script);

    // Check expected script length
    if (script_length_for_variant(script_variant) != target_script_len) {
        JADE_LOGE("Receive script unexpected size");
        return false;
    }

    // Build our script
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient
    if (!wallet_build_singlesig_script(
            network_id, script_variant, hdkey, trial_script, sizeof(trial_script), &trial_script_len)) {
        // Failed to build script
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(target_script, trial_script, trial_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Use the passed multisig to derive the signers pubkeys, and if they seem good to make the output script
// Return whether that is all good and the generated output script matches the passed target script
static bool verify_multisig_script_matches(const multisig_data_t* multisig_data, const uint32_t* path,
    const size_t path_len, const key_iter* iter, const uint8_t* target_script, const size_t target_script_len)
{
    JADE_ASSERT(multisig_data);
    JADE_ASSERT(path);
    JADE_ASSERT(path_len);
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    // Ensure script length matches
    if (script_length_for_variant(multisig_data->variant) != target_script_len) {
        JADE_LOGD("Mismatch in script size");
        return false;
    }

    // Ensure number of signatories match
    const size_t num_keys = key_iter_get_num_keys(iter);
    if (multisig_data->num_xpubs != num_keys) {
        JADE_LOGD("Mismatch in number of signatories");
        return false;
    }

    // Check pubkeys match those given
    struct ext_key hdkey;
    uint8_t pubkeys[MAX_ALLOWED_SIGNERS * EC_PUBLIC_KEY_LEN]; // Sufficient
    const size_t pubkeys_len = multisig_data->num_xpubs * EC_PUBLIC_KEY_LEN;
    for (size_t i = 0; i < multisig_data->num_xpubs; ++i) {
        // Derive a pubkey for this registered signer based for the common path tail
        const uint8_t* xpub = multisig_data->xpubs + (i * BIP32_SERIALIZED_LEN);
        if (!wallet_derive_pubkey(xpub, BIP32_SERIALIZED_LEN, path, path_len, BIP32_FLAG_SKIP_HASH, &hdkey)) {
            JADE_LOGE("Failed to derive pubkey from xpub and path (len %u)", path_len);
            return false;
        }

        // See if it is present in the iterators keypath map
        if (!key_iter_contains_pubkey(iter, hdkey.pub_key, sizeof(hdkey.pub_key))) {
            // Derived key not in map
            JADE_LOGD("Derived key not present in output keymap");
            return false;
        }

        // Copy pubkey
        uint8_t* const dest = pubkeys + (i * EC_PUBLIC_KEY_LEN);
        memcpy(dest, hdkey.pub_key, EC_PUBLIC_KEY_LEN);
    }

    // Build multisig script
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient;
    if (!wallet_build_multisig_script(multisig_data->variant, multisig_data->sorted, multisig_data->threshold, pubkeys,
            pubkeys_len, trial_script, sizeof(trial_script), &trial_script_len)) {
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(trial_script, target_script, target_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Use the passed descriptor to derive the output script
// Return whether the generated output script matches the passed target script
static bool verify_descriptor_script_matches_impl(const char* descriptor_name, const descriptor_data_t* descriptor,
    const network_t network_id, const uint32_t multi_index, const uint32_t index, const uint8_t* target_script,
    const size_t target_script_len)
{
    JADE_ASSERT(descriptor_name);
    JADE_ASSERT(descriptor);
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    // Build descriptor script
    const char* errmsg = NULL;
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient;
    if (!wallet_build_descriptor_script(network_id, descriptor_name, descriptor, multi_index, index, trial_script,
            sizeof(trial_script), &trial_script_len, &errmsg)) {
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(trial_script, target_script, target_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Use the passed descriptor to derive the output script
// Return whether the generated output script matches the passed target script
static bool verify_descriptor_script_matches(const char* descriptor_name, const descriptor_data_t* descriptor,
    const network_t network_id, const uint32_t* path, const size_t path_len, const key_iter* iter,
    const uint8_t* target_script, const size_t target_script_len)
{
    JADE_ASSERT(descriptor_name);
    JADE_ASSERT(descriptor);
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(path);
    JADE_ASSERT(path_len);
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    // Ensure number of pubkeys is not less than the number of xpub signers
    // (xpubs can be reused with different paths, but they cannot be left unused)
    // Note: for Elements confidential descriptors, @B is the blinding key (not a signing xpub),
    // so we count only values that are NOT the blinding-key placeholder.
    size_t num_signing_values = 0;
    for (size_t i = 0; i < descriptor->num_values; ++i) {
        const string_value_t* const val = &descriptor->values[i];
        const bool is_blinding_key = val->key_len == 2 && !strncmp(val->key, "@B", 2);
        if (!is_blinding_key) {
            ++num_signing_values;
        }
    }
    const size_t num_keys = key_iter_get_num_keys(iter);
    if (num_signing_values > num_keys) {
        JADE_LOGD("Mismatch in number of signatories");
        return false;
    }

    // Get the final path index
    const uint32_t index = path[path_len - 1];

    // If longer path tail, try descriptor with multi-path 1
    uint32_t multi_index = 1;
    if (path_len > 1
        && verify_descriptor_script_matches_impl(
            descriptor_name, descriptor, network_id, multi_index, index, target_script, target_script_len)) {
        return true;
    }

    multi_index = 0;
    return verify_descriptor_script_matches_impl(
        descriptor_name, descriptor, network_id, multi_index, index, target_script, target_script_len);
}

// Try to find a multisig registration which creates the passed script with the given
// key iterators keys.  Our signer's path tail is passed in, and is assumed to be common across signers.
static bool get_suitable_multisig_record(const key_iter* iter, const uint32_t* path, const size_t path_len,
    const uint8_t* target_script, const size_t target_script_len, char* wallet_name, const size_t wallet_name_len,
    multisig_data_t* const multisig_data)
{
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);
    JADE_ASSERT(wallet_name);
    JADE_ASSERT(wallet_name_len);
    JADE_ASSERT(multisig_data);

    // Load multisig record names saved in nvs
    char names[MAX_MULTISIG_REGISTRATIONS][NVS_KEY_NAME_MAX_SIZE]; // Sufficient
    const size_t num_names = sizeof(names) / sizeof(names[0]);
    size_t num_multisigs = 0;
    if (!storage_get_all_multisig_registration_names(names, num_names, &num_multisigs)) {
        JADE_LOGE("Error loading multisig record names");
        return false;
    }

    // Iterate over named persisted multisigs to see if one fits
    for (int i = 0; i < num_multisigs; ++i) {
        const char* errmsg = NULL;
        if (!multisig_load_from_storage(names[i], multisig_data, NULL, 0, NULL, &errmsg)) {
            JADE_LOGD("Ignoring multisig %s as not valid for this wallet", names[i]);
            continue;
        }

        JADE_LOGD("Trying loaded multisig: %s", names[i]);
        if (!verify_multisig_script_matches(multisig_data, path, path_len, iter, target_script, target_script_len)) {
            JADE_LOGD("Receive script failed validation with %s", names[i]);
            continue;
        }

        // Found suitable record
        JADE_LOGI("Found suitable multisig record: %s", names[i]);
        JADE_ASSERT(strlen(names[i]) < wallet_name_len);
        strcpy(wallet_name, names[i]);
        return true;
    }

    JADE_LOGW("No suitable multisig record found");
    return false;
}

// Try to find a descriptor registration which creates the passed script with the given
// key iterators keys.  Our signer's path tail is passed in, and is assumed to be common across signers.
static bool get_suitable_descriptor_record(const key_iter* iter, const uint32_t* path, const size_t path_len,
    const uint8_t* target_script, const size_t target_script_len, const network_t network_id, char* wallet_name,
    const size_t wallet_name_len, descriptor_data_t* const descriptor)
{
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(wallet_name);
    JADE_ASSERT(wallet_name_len);
    JADE_ASSERT(descriptor);

    // Load descriptor record names saved in nvs
    char names[MAX_DESCRIPTOR_REGISTRATIONS][NVS_KEY_NAME_MAX_SIZE]; // Sufficient
    const size_t num_names = sizeof(names) / sizeof(names[0]);
    size_t num_descriptors = 0;
    if (!storage_get_all_descriptor_registration_names(names, num_names, &num_descriptors)) {
        JADE_LOGE("Error loading descriptor record names");
        return false;
    }

    // Iterate over named persisted descriptors to see if one fits
    for (int i = 0; i < num_descriptors; ++i) {
        const char* errmsg = NULL;
        if (!descriptor_load_from_storage(names[i], descriptor, &errmsg)) {
            JADE_LOGD("Ignoring descriptor %s as not valid for this wallet", names[i]);
            continue;
        }

        JADE_LOGI("Trying loaded descriptor: %s", names[i]);
        if (!verify_descriptor_script_matches(
                names[i], descriptor, network_id, path, path_len, iter, target_script, target_script_len)) {
            JADE_LOGD("Receive script failed validation with %s", names[i]);
            continue;
        }

        // Found suitable record
        JADE_LOGI("Found suitable descriptor record: %s", names[i]);
        JADE_ASSERT(strlen(names[i]) < wallet_name_len);
        strcpy(wallet_name, names[i]);
        return true;
    }

    JADE_LOGW("No suitable descriptor record found");
    return false;
}

// Examine outputs for change we can automatically validate
static bool psbt_update_outputs(const network_t network_id, struct wally_psbt* psbt, const uint8_t signing_flags,
    const char* wallet_name, const multisig_data_t* multisig_data, const descriptor_data_t* descriptor,
    output_info_t* output_info, const char** errmsg)
{
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(psbt);
    // wallet_name, multisig_data and descriptor optional
    JADE_ASSERT(output_info);
    JADE_INIT_OUT_PPTR(errmsg);

    const bool is_liquid = network_is_liquid(network_id);
    JADE_ASSERT(!multisig_data || !descriptor); // cannot have both

    key_iter iter; // Holds any public key in use

    // Check each output in turn
    for (size_t index = 0; index < psbt->num_outputs; ++index) {
        size_t written = 0;
        output_info_t* const outinfo = output_info + index;

        // If liquid, look for blinding data and explicit fees (scriptless outputs)
        if (is_liquid) {
            if ((wally_psbt_get_output_asset_commitment_len(psbt, index, &written) == WALLY_OK && written)
                || (wally_psbt_get_output_value_commitment_len(psbt, index, &written) == WALLY_OK && written)) {
                outinfo->flags |= OUTPUT_FLAG_CONFIDENTIAL;
            }

            if (wally_psbt_get_output_blinding_public_key(
                    psbt, index, outinfo->blinding_key, sizeof(outinfo->blinding_key), &written)
                    == WALLY_OK
                && written) {
                JADE_ASSERT(written == sizeof(outinfo->blinding_key));
                outinfo->flags |= OUTPUT_FLAG_HAS_BLINDING_KEY;
            }

            if (wally_psbt_has_output_amount(psbt, index, &written) == WALLY_OK && written
                && wally_psbt_get_output_amount(psbt, index, &outinfo->value) == WALLY_OK
                && wally_psbt_get_output_asset(psbt, index, outinfo->asset_id, sizeof(outinfo->asset_id), &written)
                    == WALLY_OK
                && written) {
                JADE_ASSERT(written == sizeof(outinfo->asset_id));
                reverse_in_place(outinfo->asset_id, sizeof(outinfo->asset_id));
                outinfo->flags |= OUTPUT_FLAG_HAS_UNBLINDED;
            }

            if (wally_psbt_get_output_script_len(psbt, index, &written) != WALLY_OK || !written) {
                // Fee output
                if ((outinfo->flags & OUTPUT_FLAG_CONFIDENTIAL) || !(outinfo->flags & OUTPUT_FLAG_HAS_UNBLINDED)) {
                    *errmsg = "Fee output (without script) cannot be blinded";
                    return false;
                }
                // Fee outputs can't be ours or change: skip further processing
                JADE_ASSERT(!(outinfo->flags & (OUTPUT_FLAG_IS_OURS | OUTPUT_FLAG_CHANGE)));
                continue;
            }
        }

        JADE_LOGD("Considering output %u for change", index);

        // Initially we assume the output isn't a wallet output or wallet
        // change, so the user must explicitly confirm it.
        JADE_ASSERT(!(outinfo->flags & (OUTPUT_FLAG_IS_OURS | OUTPUT_FLAG_CHANGE)));

        // Find the first key belonging to this signer
        if (!key_iter_output_begin_public(psbt, index, &iter)) {
            // No key in this output belongs to this signer
            JADE_LOGD("No key in output %u, ignoring", index);
            continue;
        }

        // Get the key path, and check the penultimate element
        size_t path_len = 0;
        uint32_t path[MAX_PATH_LEN];
        if (!key_iter_get_path(&iter, path, MAX_PATH_LEN, &path_len)) {
            JADE_LOGE("No valid path in output %u, ignoring", index);
            continue;
        }
        const bool is_change = path_len >= 2 && path[path_len - 2] == 1;

        // Get the output scriptpubkey
        uint8_t tx_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient
        size_t tx_script_len = 0;
        if (wally_psbt_get_output_script(psbt, index, tx_script, sizeof(tx_script), &tx_script_len) != WALLY_OK
            || tx_script_len > sizeof(tx_script)) {
            JADE_LOGE("Failed to get output script for output %u", index);
            continue;
        }

        const size_t num_keys = key_iter_get_num_keys(&iter);
        if (num_keys == 1) {
            JADE_ASSERT(iter.key_index == 0); // only key present

            // Skip if we did not sign any singlesig inputs
            if (!(signing_flags & PSBT_SIGNING_SINGLESIG)) {
                JADE_LOGD("Ignoring singlesig output %u as not signing singlesig inputs", index);
                continue;
            }

            // Get our script 'variant'
            size_t script_type;
            script_variant_t script_variant;
            if (wally_scriptpubkey_get_type(tx_script, tx_script_len, &script_type) != WALLY_OK
                || !get_singlesig_variant_from_script_type(script_type, &script_variant)) {
                JADE_LOGE("Failed to get valid script variant type");
                continue;
            }

            // Check that we can generate a script that matches the tx
            if (!verify_singlesig_script_matches(network_id, script_variant, &iter.hdkey, tx_script, tx_script_len)) {
                JADE_LOGW("Receive script failed validation");
                continue;
            }

            // Change path valid and matches tx output script
            JADE_LOGI("Output %u singlesig %s path/script validated", index, is_change ? "change" : "receive");

            // Set appropriate flags
            outinfo->flags |= OUTPUT_FLAG_IS_OURS;
            if (is_change) {
                outinfo->flags |= OUTPUT_FLAG_CHANGE;
            }

            // Check the path is as expected
            if (!wallet_is_expected_singlesig_path(network_id, script_variant, is_change, path, path_len)) {
                // Not our standard change path - add warning
                char path_str[MAX_PATH_STR_LEN(MAX_PATH_LEN)];
                const bool path_only = false;
                const bool have_path_str
                    = wallet_bip32_path_as_str(path, path_len, path_str, sizeof(path_str), path_only);
                const int ret = snprintf(outinfo->message, sizeof(outinfo->message), "Unusual receive path: %s",
                    have_path_str ? path_str : "too long");
                JADE_ASSERT(ret > 0 && ret < sizeof(outinfo->message));
            }
        } else if (signing_flags == (PSBT_SIGNING_GREEN_MULTISIG | PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED)) {
            // Signed only Green multisig inputs, only consider similar outputs
            JADE_ASSERT(iter.key_index < num_keys);

            struct ext_key recovery_hdkey;
            struct ext_key* recovery_p = num_keys == 3 ? &recovery_hdkey : NULL;
            if (!is_green_multisig_signers(network_id, &iter, recovery_p)) {
                JADE_LOGD("Ignoring non-green-multisig output %u as only signing green-multisig inputs", index);
                continue;
            }

            if (iter.is_ga_2of3_recovery_key
                || !verify_ga_script_matches(
                    network_id, &iter.hdkey, recovery_p, path, path_len, tx_script, tx_script_len)) {
                // Not able to verify that output belongs to green 2of3 when Jade matches recovery key
                // as backend path is calculated from user key.
                JADE_LOGD("Receive script failed validation for Green multisig");
                continue;
            }

            // Change path valid and matches expected output script
            JADE_LOGI("Output %u green-multisig path/script validated", index);

            // Set appropriate flags - note Green wallet-output is always assumed to be change
            outinfo->flags |= (OUTPUT_FLAG_IS_OURS | OUTPUT_FLAG_CHANGE);

        } else if (signing_flags == (PSBT_SIGNING_MULTISIG | PSBT_SIGNING_SINGLE_MULTISIG_RECORD)) {
            // Generic multisig or descriptor
            JADE_ASSERT(iter.key_index < num_keys);
            JADE_ASSERT(!multisig_data != !descriptor); // one or the other

            // Get the path tail after the last hardened element
            const size_t path_tail_start = path_get_unhardened_tail_index(path, path_len);
            JADE_ASSERT(path_tail_start <= path_len);
            const size_t path_tail_len = path_len - path_tail_start;

            if (multisig_data
                && !verify_multisig_script_matches(
                    multisig_data, &path[path_tail_start], path_tail_len, &iter, tx_script, tx_script_len)) {
                JADE_LOGD("Receive script failed validation with multisig %s", wallet_name);
                continue;
            }
            if (descriptor
                && !verify_descriptor_script_matches(wallet_name, descriptor, network_id, &path[path_tail_start],
                    path_tail_len, &iter, tx_script, tx_script_len)) {
                JADE_LOGD("Receive script failed validation with descriptor %s", wallet_name);
                continue;
            }

            // Change path valid and matches expected output script
            JADE_LOGI("Output %u multisig %s path/script validated: %s", index, is_change ? "change" : "receive",
                wallet_name);

            // Set appropriate flags
            outinfo->flags |= OUTPUT_FLAG_IS_OURS;
            if (is_change) {
                outinfo->flags |= OUTPUT_FLAG_CHANGE;
            }

            // Check path tail looks as expected
            if (!wallet_is_expected_multisig_path(iter.key_index, is_change, &path[path_tail_start], path_tail_len)) {
                // Not our standard change path - add warning
                char path_str[MAX_PATH_STR_LEN(MAX_PATH_LEN)];
                const bool path_only = false;
                const bool have_path_str
                    = wallet_bip32_path_as_str(path, path_len, path_str, sizeof(path_str), path_only);
                const int ret = snprintf(outinfo->message, sizeof(outinfo->message), "Unusual change path suffix: %s",
                    have_path_str ? path_str : "too long");
                JADE_ASSERT(ret > 0 && ret < sizeof(outinfo->message));
            }
        } else {
            // Skip if we did not sign *only* multisig inputs for a single multisig record
            JADE_LOGI(
                "Ignoring multisig output %u as not signing only multisig inputs for a single registration", index);
        }
    }
    return true;
}

// Return whether an input has a supported signing script
static bool is_valid_input_signing_script(
    const struct wally_psbt* psbt, const size_t index, const struct wally_tx_output* utxo, const uint32_t sig_type)
{
    JADE_ASSERT(psbt && index < psbt->num_inputs && utxo);

    if (sig_type != WALLY_SIGTYPE_PRE_SW && sig_type != WALLY_SIGTYPE_SW_V0 && sig_type != WALLY_SIGTYPE_SW_V1) {
        return false; // Unknown sig_type
    }

    size_t prevout_type = 0;
    size_t redeem_len = 0;
    if (wally_scriptpubkey_get_type(utxo->script, utxo->script_len, &prevout_type) != WALLY_OK
        || wally_psbt_get_input_redeem_script_len(psbt, index, &redeem_len) != WALLY_OK
        || (prevout_type == WALLY_SCRIPT_TYPE_P2SH && !redeem_len)) {
        return false; // P2SH missing the corresponding redeem script
    }

    uint8_t script[WALLY_SCRIPTSIG_MAX_LEN];
    size_t script_len = 0;
    size_t scriptcode_len = 0;
    if (wally_psbt_get_input_signing_script(psbt, index, script, sizeof(script), &script_len) != WALLY_OK
        || script_len > sizeof(script)
        || wally_psbt_get_input_scriptcode_len(psbt, index, script, script_len, &scriptcode_len) != WALLY_OK
        || scriptcode_len > WALLY_SCRIPTSIG_MAX_LEN) {
        return false; // Signing script or scriptcode too large
    }

    if (sig_type == WALLY_SIGTYPE_SW_V1 && prevout_type != WALLY_SCRIPT_TYPE_P2TR) {
        return false; // Attempting to v1 sign a non-v1 input
    }

    size_t witness_len = 0;
    size_t script_type = 0;
    if (wally_psbt_get_input_witness_script_len(psbt, index, &witness_len) != WALLY_OK) {
        return false; // Error fetching witness script length
    }
    if (witness_len) {
        // Witness script is present
        if (wally_scriptpubkey_get_type(script, script_len, &script_type) != WALLY_OK
            || script_type != WALLY_SCRIPT_TYPE_P2WSH) {
            return false; // scriptPubKey/redeem script is not P2WSH
        }
    }
    return true;
}

// Deduce the network to try to sign with given a psbt/pset.
network_t network_from_psbt_type(struct wally_psbt* psbt)
{
    JADE_ASSERT(psbt);
    size_t is_elements = 0;
    JADE_WALLY_VERIFY(wally_psbt_is_elements(psbt, &is_elements));
    if (keychain_get_network_type_restriction() == NETWORK_TYPE_TEST) {
        return is_elements ? NETWORK_LIQUID_TESTNET : NETWORK_BITCOIN_TESTNET;
    }
    return is_elements ? NETWORK_LIQUID : NETWORK_BITCOIN;
}

// Verify a btc transaction prevout.
// TODO: Use wally to verify this when its validation functions are exposed.
static bool is_valid_btc_prevout(
    const struct wally_psbt_input* input, const struct wally_tx_input* tx_input, const char** errmsg)
{
    JADE_ASSERT(input && input->utxo && tx_input && errmsg);

    uint8_t txhash[WALLY_TXHASH_LEN];
    const int res = wally_tx_get_txid(input->utxo, txhash, sizeof(txhash));
    if (res != WALLY_OK || sodium_memcmp(txhash, tx_input->txhash, sizeof(txhash)) != 0) {
        *errmsg = "Input non-witness utxo cannot be verified against transaction input data";
        return false;
    }

    if (input->utxo->num_outputs <= tx_input->index) {
        *errmsg = "Input non-witness utxo missing corresponding output";
        return false;
    }

    const struct wally_tx_output* const witness = input->witness_utxo;
    if (witness) {
        const struct wally_tx_output* const prevout = &input->utxo->outputs[tx_input->index];
        if (witness->satoshi != prevout->satoshi || witness->script_len != prevout->script_len
            || (prevout->script_len && sodium_memcmp(witness->script, prevout->script, prevout->script_len))) {
            *errmsg = "Input witness utxo does not match non-witness utxo";
            return false;
        }
    }

    return true;
}

// Sign a psbt/pset - the passed wally psbt struct is updated with any signatures.
// Returns 0 if no errors occurred - does not necessarily indicate that signatures were added.
// Returns an rpc/message error code on error, and the error string should be populated.
int sign_psbt(jade_process_t* process, CborValue* params, const network_t network_id, struct wally_psbt* psbt,
    const bool is_qr, const char** errmsg)
{
    JADE_ASSERT(psbt);
    JADE_INIT_OUT_PPTR(errmsg);
    JADE_ASSERT(network_id != NETWORK_NONE);
    int retval = 0;

    size_t is_elements = 0;
    JADE_WALLY_VERIFY(wally_psbt_is_elements(psbt, &is_elements));
    if (!is_elements != !network_is_liquid(network_id)) {
        *errmsg = "Network/psbt type mismatch";
        return CBOR_RPC_BAD_PARAMETERS;
    }
    const bool for_liquid = is_elements;
    // Liquid: Optional ELIP-0101 genesis blockhash can override test network defaults.
    // Defers to params_genesis_hash() for validation (only needed for Liquid/PSET).
    size_t has_genesis_blockhash = 0;
    if (for_liquid) {
        JADE_WALLY_VERIFY(wally_psbt_has_global_genesis_blockhash(psbt, &has_genesis_blockhash));
        const uint8_t* psbt_genesis = has_genesis_blockhash ? psbt->genesis_blockhash : NULL;
        const size_t psbt_genesis_len = has_genesis_blockhash ? sizeof(psbt->genesis_blockhash) : 0;
        params_genesis_hash(network_id, for_liquid, psbt_genesis, psbt_genesis_len, psbt->genesis_blockhash,
            sizeof(psbt->genesis_blockhash), errmsg);
        if (*errmsg) {
            return CBOR_RPC_BAD_PARAMETERS;
        }
    }

    uint64_t explicit_fee = 0; // Liquid: Value of the explicit fee output
    struct wally_tx* tx = NULL; // Holds the extracted tx

    // Fetch the tx to sign
    if (psbt->version == WALLY_PSBT_VERSION_0) {
        tx = psbt->tx; // For v0, use the PSBT tx directly
    } else if (wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &tx) != WALLY_OK) {
        *errmsg = "Failed to extract valid txn from passed psbt";
        return CBOR_RPC_BAD_PARAMETERS;
    }
    JADE_ASSERT(tx && tx->num_inputs == psbt->num_inputs && tx->num_outputs == psbt->num_outputs);

    if (!params_txn_validate(network_id, for_liquid, tx, &explicit_fee, errmsg)) {
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup_tx;
    }

    asset_summary_t *in_sums = NULL, *out_sums = NULL;
    size_t num_in_sums = 0, num_out_sums = 0;
    bool is_partial = false;
    TxType_t txtype = TXTYPE_SEND_PAYMENT;
    // Liquid: Get any data from the optional 'additional_info' section
    if (for_liquid && process && params
        && !params_additional_info(
            process, params, tx, &txtype, &is_partial, &in_sums, &num_in_sums, &out_sums, &num_out_sums, errmsg)) {
        // Note in_sums/out_sums are cleared automatically at process exit
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup_tx;
    }

    key_iter iter; // Holds any public/private key in use
    SENSITIVE_PUSH(&iter, sizeof(iter));

    // We track if the type of the inputs we are signing changes (ie. single-sig vs
    // green/multisig/other) so we can show a warning to the user if so.
    script_flavour_t aggregate_inputs_scripts_flavour = SCRIPT_FLAVOUR_NONE;

    // Output info
    output_info_t* const output_info = JADE_CALLOC(psbt->num_outputs, sizeof(output_info_t));

    // Go through each of the inputs summing amounts
    // Also, if we are signing this input, inspect the script type and any multisig info
    // For inputs we are signing, record the signature type
    uint8_t* const sig_types = JADE_CALLOC(psbt->num_inputs, sizeof(uint8_t));
    uint64_t unverified_input_amount = 0, input_amount = 0;
    uint8_t signing_flags = 0;
    bool signing_segwit_v0 = false;
    char wallet_name[NVS_KEY_NAME_MAX_SIZE] = { '\0' };
    multisig_data_t* multisig_data = NULL;
    descriptor_data_t* descriptor = NULL;
    for (size_t index = 0; index < psbt->num_inputs; ++index) {
        struct wally_psbt_input* input = &psbt->inputs[index];

        // Get the utxo being spent
        const struct wally_tx_output* utxo = NULL;
        if (wally_psbt_get_input_best_utxo(psbt, index, &utxo) != WALLY_OK || !utxo) {
            *errmsg = "Input utxo missing";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        if (!for_liquid) {
            if (!utxo->satoshi) {
                *errmsg = "input amounts must be non-zero";
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }
            uint64_t* amt = &input_amount;
            if (!input->utxo && psbt->num_inputs != 1) {
                // Treat witness-only amounts as unverified in txs that
                // may be vulnerable to the segwit fee attack.
                amt = &unverified_input_amount;
            }
            if (!checked_add_uint64(*amt, utxo->satoshi, amt)) {
                *errmsg = "Total input amounts exceed maximum";
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }
        }

        if (!key_iter_input_begin_public(psbt, index, &iter)) {
            // Our key not present: we are not signing this input.
            // Fox BTC, validate the input's prevout, as it contributes to the fee
            if (!for_liquid && input->utxo && !is_valid_btc_prevout(input, &tx->inputs[index], errmsg)) {
                retval = CBOR_RPC_BAD_PARAMETERS; // Invalid prevout
                goto cleanup;
            }
            continue;
        }

        // Found our key - we are signing this input
        JADE_LOGD("Key %u belongs to this signer, so we will need to sign input %u", iter.key_index, index);

        if (for_liquid && in_sums) {
            uint8_t asset_id[32];
            size_t written = 0;
            if (!input->has_amount
                || wally_psbt_input_get_asset(input, asset_id, sizeof(asset_id), &written) != WALLY_OK
                || written != sizeof(asset_id)) {
                // If additional_info is present, the caller must provide explicit
                // value/asset along with their proofs (checked during parsing)
                *errmsg = "Missing input explicit asset or value";
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }
            // TODO: additional_info should store asset_ids in binary order,
            // so we shouldn't have to reverse_in_place() here
            reverse_in_place(asset_id, sizeof(asset_id));
            if (!asset_summary_update(in_sums, num_in_sums, asset_id, sizeof(asset_id), input->amount)) {
                *errmsg = "Failed to validate input/output summary information";
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }
        }

        uint32_t sig_type;
        if (wally_psbt_get_input_signature_type(psbt, index, &sig_type) != WALLY_OK) {
            *errmsg = "Failed to determine input signature type";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        signing_segwit_v0 |= sig_type == WALLY_SIGTYPE_SW_V0;

        if (!is_valid_input_signing_script(psbt, index, utxo, sig_type)) {
            *errmsg = "Unsupported or invalid input script";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        sig_types[index] = (uint8_t)sig_type; // Sufficient
        if (sig_type == WALLY_SIGTYPE_SW_V1 && txtype == TXTYPE_SWAP) {
            // The Liquid segwit v1 signature hash does not currently support swaps
            *errmsg = "Swap transactions cannot contain taproot inputs";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }

        const size_t num_keys = key_iter_get_num_keys(&iter);
        if (num_keys > 1) {
            const bool is_green = is_green_multisig_signers(network_id, &iter, NULL);
            signing_flags |= is_green ? PSBT_SIGNING_GREEN_MULTISIG : PSBT_SIGNING_MULTISIG;
        } else {
            signing_flags |= PSBT_SIGNING_SINGLESIG;
        }

        // Check sighash, but only if one was provided (the default is always valid)
        if (input->sighash && !sighash_is_supported(txtype, sig_type, input->sighash, for_liquid, is_partial)) {
            JADE_LOGW("Unsupported sighash for signing input %u", index);
            *errmsg = "Unsupported sighash value";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }

        // Track the types of the input prevout scripts
        if (utxo->script && utxo->script_len) {
            bool is_p2tr = false;
            const script_flavour_t script_flavour = get_script_flavour(utxo->script, utxo->script_len, &is_p2tr);
            if (is_p2tr != (sig_type == WALLY_SIGTYPE_SW_V1)) {
                *errmsg = "Unsupported or invalid input script";
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }
            update_aggregate_scripts_flavour(script_flavour, &aggregate_inputs_scripts_flavour);
        }

        // If multisig, see if all signing inputs match the same persisted wallet record
        // and if so, cache the record details to use later to verify any multisig change outputs
        if (signing_flags & PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED) {
            // Already abandoned multisig change detection - do nothing
        } else if (signing_flags & (PSBT_SIGNING_SINGLESIG | PSBT_SIGNING_GREEN_MULTISIG)) {
            // Green-multisig or singlesig input - mark multisig change detection as abandoned
            JADE_LOGW("Signing singlesig or Green-multisig input %u - multisig change detection abandoned", index);
            signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
        } else {
            size_t path_len = 0;
            uint32_t path[MAX_PATH_LEN];
            if (!key_iter_get_path(&iter, path, MAX_PATH_LEN, &path_len)) {
                JADE_LOGE("No valid path in input %u, ignoring", index);
                continue;
            }

            // Get the path tail after the last hardened element
            const size_t path_tail_start = path_get_unhardened_tail_index(path, path_len);
            JADE_ASSERT(path_tail_start <= path_len);
            const size_t path_tail_len = path_len - path_tail_start;

            if (signing_flags & PSBT_SIGNING_SINGLE_MULTISIG_RECORD) {
                // Test this input against the record previously found
                JADE_ASSERT(!multisig_data != !descriptor); // must be one or the other

                if (multisig_data
                    && !verify_multisig_script_matches(
                        multisig_data, &path[path_tail_start], path_tail_len, &iter, utxo->script, utxo->script_len)) {
                    // Previously found multisig record does not work for this input.  Abandon multisig
                    // change detection.
                    JADE_LOGW("Previously found multisig record '%s' inappropriate for input %u - change "
                              "detection abandoned",
                        wallet_name, index);
                    signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
                }

                if (descriptor
                    && !verify_descriptor_script_matches(wallet_name, descriptor, network_id, &path[path_tail_start],
                        path_tail_len, &iter, utxo->script, utxo->script_len)) {
                    // Previously found descriptor record does not work for this input.  Abandon multisig
                    // change detection.
                    JADE_LOGW("Previously found descriptor record '%s' inappropriate for input %u - change "
                              "detection abandoned",
                        wallet_name, index);
                    signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
                }
            } else {
                // Search all multisig and descriptor records looking for one that fits this input
                multisig_data = JADE_MALLOC(sizeof(multisig_data_t));
                if (get_suitable_multisig_record(&iter, &path[path_tail_start], path_tail_len, utxo->script,
                        utxo->script_len, wallet_name, sizeof(wallet_name), multisig_data)) {
                    JADE_LOGI("Signing multisig input - registered multisig record found: %s", wallet_name);
                    signing_flags |= PSBT_SIGNING_SINGLE_MULTISIG_RECORD;
                } else {
                    free(multisig_data);
                    multisig_data = NULL;
                }

                if (!multisig_data && (!for_liquid || descriptor_allow_liquid())) {
                    descriptor = JADE_MALLOC(sizeof(descriptor_data_t));
                    if (get_suitable_descriptor_record(&iter, &path[path_tail_start], path_tail_len, utxo->script,
                            utxo->script_len, network_id, wallet_name, sizeof(wallet_name), descriptor)) {
                        JADE_LOGI("Signing multisig input - registered descriptor record found: %s", wallet_name);
                        signing_flags |= PSBT_SIGNING_SINGLE_MULTISIG_RECORD;
                    } else {
                        free(descriptor);
                        descriptor = NULL;
                    }
                }

                if (!multisig_data && !descriptor) {
                    // No suitable multisig or descriptor record - mark as abandoned
                    JADE_LOGW(
                        "No multisig or descriptor record found for input %u - change detection abandoned", index);
                    signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
                }
            }
        }
    } // iterate keys

    // Examine outputs for liquid unblinded info and fees, and for change we can automatically validate
    if (!psbt_update_outputs(
            network_id, psbt, signing_flags, wallet_name, multisig_data, descriptor, output_info, errmsg)) {
        // errmsg will be populated
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup;
    }

    // Explicit fee is only valid for Liquid
    JADE_ASSERT(!explicit_fee || for_liquid);

    if (for_liquid) {
        // Liquid: Validate commitments, outputs and additional_info
        if (!validate_elements_outputs(
                network_id, tx, txtype, output_info, in_sums, num_in_sums, out_sums, num_out_sums, errmsg)) {
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }

        // Liquid: Check the summary information for each asset as previously confirmed
        // by the user is consistent with the verified input and outputs.
        if (!asset_summary_validate(in_sums, num_in_sums) || !asset_summary_validate(out_sums, num_out_sums)) {
            JADE_LOGW("Failed to fully validate input and output summary information");
            *errmsg = "Failed to validate input/output summary information";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        } else if (in_sums || out_sums) {
            JADE_LOGI("Input and output summary information validated");
        }

        const asset_info_t* assets = NULL;
        const size_t num_assets = 0;

        if (txtype == TXTYPE_SWAP) {
            // Liquid: Confirm wallet-summary info (ie. net inputs and outputs)
            if (!show_elements_swap_activity(
                    network_id, is_partial, in_sums, num_in_sums, out_sums, num_out_sums, assets, num_assets)) {
                *errmsg = "User declined to sign swap transaction";
                retval = CBOR_RPC_USER_CANCELLED;
                goto cleanup;
            }
        } else {
            // Confirm all non-change outputs
            if (!show_elements_transaction_outputs_activity(network_id, tx, output_info, assets, num_assets)) {
                *errmsg = "User declined to sign psbt";
                retval = CBOR_RPC_USER_CANCELLED;
                goto cleanup;
            }
        }
        JADE_LOGD("User accepted outputs");

        if (is_partial && !explicit_fee) {
            // Partial tx without fees - can skip the fee screen
            JADE_LOGI("No fees for partial tx, so skipping fee confirmation screen");
        } else {
            // User to agree fee amount
            // Check to see whether user accepted or declined
            if (!show_elements_fee_confirmation_activity(
                    network_id, tx, output_info, aggregate_inputs_scripts_flavour, explicit_fee, txtype, is_partial)) {
                *errmsg = "User declined to sign psbt";
                retval = CBOR_RPC_USER_CANCELLED;
                goto cleanup;
            }
            JADE_LOGD("User accepted fee");
        }
    } else {
        // Bitcoin: Sanity check amounts
        uint64_t output_amount = 0;
        if (wally_tx_get_total_output_satoshi(tx, &output_amount) != WALLY_OK) {
            *errmsg = "Total output amounts exceed maximum";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        uint64_t total_input_amount = 0;
        if (!checked_add_uint64(unverified_input_amount, input_amount, &total_input_amount)) {
            *errmsg = "Total input amounts exceed maximum";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        if (unverified_input_amount && !signing_segwit_v0) {
            // Not signing segwit v0 inputs - not vulnerable to segwit fee attack.
            // Treat unverified inputs as verified, since any sigs generated
            // for them are invalid in any other tx.
            unverified_input_amount = 0;
            input_amount = total_input_amount;
        }
        if (output_amount > total_input_amount) {
            *errmsg = "Total input amounts less than total output amounts";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }

        if (!show_btc_transaction_outputs_activity(network_id, tx, output_info)) {
            *errmsg = "User declined to sign psbt";
            retval = CBOR_RPC_USER_CANCELLED;
            goto cleanup;
        }
        JADE_LOGD("User accepted outputs");

        // User to agree fee amount
        // Check to see whether user accepted or declined
        if (!show_btc_fee_confirmation_activity(network_id, tx, output_info, aggregate_inputs_scripts_flavour,
                input_amount, output_amount, unverified_input_amount != 0)) {
            *errmsg = "User declined to sign psbt";
            retval = CBOR_RPC_USER_CANCELLED;
            goto cleanup;
        }
        JADE_LOGD("User accepted fee");

        if (unverified_input_amount != 0 && !is_qr) {
            const char* fee_msg[] = { "Fee may be higher", "than shown.", "Sign anyway?" };
            if (!await_yesno_activity("Sign Transaction", fee_msg, 3, false, "blkstrm.com/inputs")) {
                *errmsg = "User declined to sign psbt";
                retval = CBOR_RPC_USER_CANCELLED;
                goto cleanup;
            }
        }
    }

    // Show warning if nothing to sign
    if (!signing_flags) {
        await_message_2("There are no relevant", "inputs to be signed");
    }

    display_processing_message_activity();

    // Sign our inputs
    JADE_WALLY_VERIFY(wally_psbt_signing_cache_enable(psbt, 0));

    for (size_t index = 0; index < psbt->num_inputs; ++index) {
        // See if we flagged this input for signing
        if (!sig_types[index]) {
            JADE_LOGD("Not required to sign input %u", index);
            continue;
        }

        JADE_LOGD("Signing input %u", index);

        // Get the scriptpubkey or redeemscript, then the actual signing script, then the txhash
        uint8_t script[WALLY_SCRIPTSIG_MAX_LEN]; // Sufficient
        uint8_t scriptcode[WALLY_SCRIPTSIG_MAX_LEN]; // Sufficient
        uint8_t txhash[WALLY_TXHASH_LEN];
        size_t script_len = 0;
        size_t scriptcode_len = 0;
        if (wally_psbt_get_input_signing_script(psbt, index, script, sizeof(script), &script_len) != WALLY_OK
            || script_len > sizeof(script)
            || wally_psbt_get_input_scriptcode(
                   psbt, index, script, script_len, scriptcode, sizeof(scriptcode), &scriptcode_len)
                != WALLY_OK
            || scriptcode_len > sizeof(scriptcode)
            || wally_psbt_get_input_signature_hash(
                   psbt, index, tx, scriptcode, scriptcode_len, 0, txhash, sizeof(txhash))
                != WALLY_OK) {
            JADE_LOGE("Failed to generate tx input hash");
            *errmsg = "Failed to generate tx input hash";
            retval = CBOR_RPC_INTERNAL_ERROR;
            goto cleanup;
        }

        key_iter_input_begin(psbt, index, &iter);
        while (iter.is_valid) {
            // Sign the input with this key
            const uint32_t sign_flags = EC_FLAG_GRIND_R | (for_liquid ? EC_FLAG_ELEMENTS : 0);
            if (wally_psbt_sign_input_bip32(
                    psbt, index, iter.key_index, txhash, sizeof(txhash), &iter.hdkey, sign_flags)
                != WALLY_OK) {
                *errmsg = "Failed to generate signature";
                retval = CBOR_RPC_INTERNAL_ERROR;
                goto cleanup;
            }
            // Loop in case we need sign again - ie. we are multiple signers in a multisig
            // Continue search from next key index position
            key_iter_next(&iter);
        }
    }

    // No errors - may or may not have added signatures
    JADE_ASSERT(!retval);

cleanup:
    if (!signing_flags && for_liquid && !has_genesis_blockhash) {
        // Liquid: We didn't sign any inputs and the user didn't provide an
        // ELIP-0101 genesis blockhash, so remove it from the result PSET.
        // Note if we did sign, then per ELIP-0101 we keep any added genesis hash.
        JADE_WALLY_VERIFY(wally_bzero(psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash)));
    }

    SENSITIVE_POP(&iter);
    free(descriptor);
    free(multisig_data);
    free(sig_types);
    free(output_info);
cleanup_tx:
    if (tx && psbt->version != WALLY_PSBT_VERSION_0) {
        JADE_WALLY_VERIFY(wally_tx_free(tx));
    }
    return retval;
}

typedef struct {
    const uint8_t* bytes;
    size_t bytes_len;
    struct wally_psbt* psbt_out;
} psbt_parse_data_t;

bool parse_psbt_bytes(void* ctx)
{
    JADE_ASSERT(ctx);
    psbt_parse_data_t* data = (psbt_parse_data_t*)ctx;
    data->psbt_out = NULL;
    const uint32_t flags = WALLY_PSBT_PARSE_FLAG_STRICT | WALLY_PSBT_PARSE_FLAG_COMPLETE;
    const int wret = wally_psbt_from_bytes(data->bytes, data->bytes_len, flags, &data->psbt_out);
    return wret == WALLY_OK && data->psbt_out != NULL;
}

// PSBT bytes -> wally struct
// Returns false on error.
// Otherwise caller takes ownership of wally struct, and must call wally_psbt_free()
bool deserialise_psbt(const uint8_t* bytes, const size_t bytes_len, struct wally_psbt** psbt_out)
{
    JADE_ASSERT(bytes);
    JADE_INIT_OUT_PPTR(psbt_out);

    psbt_parse_data_t data = { .bytes = bytes, .bytes_len = bytes_len, NULL };
    bool ret = false;

    if (bytes_len <= sizeof(PSBT_MAGIC_PREFIX)) {
        ret = false; // PSBT/PSET is too short
    } else if (!memcmp(bytes, PSBT_MAGIC_PREFIX, sizeof(PSBT_MAGIC_PREFIX))) {
        // PSBT - can parse immediately
        ret = parse_psbt_bytes(&data);
    } else if (!memcmp(bytes, PSET_MAGIC_PREFIX, sizeof(PSET_MAGIC_PREFIX))) {
#ifdef CONFIG_SPIRAM
        // PSET - can need large stack to unblind and/or verify proofs - parse on dedicated stack
        const size_t stack_size = 54 * 1024; // 54kb seems sufficient
        ret = run_in_temporary_task(stack_size, parse_psbt_bytes, &data);
#else
        // NOTE: devices without SPIRAM do not have sufficient free memory
        // to parse/process any reasonable PSET.
        // TODO: Change all callers to return an error message
        JADE_LOGE("Cannot process PSET on a non-SPIRAM device");
        ret = false;
#endif
    }
    if (ret) {
        *psbt_out = data.psbt_out;
    } else {
        JADE_LOGE("Failed to parse PSBT/PSET");
    }
    return ret;
}

// PSBT wally struct -> bytes
// Returns false on error.
// Otherwise caller takes ownership of bytes, and must call free()
bool serialise_psbt(const struct wally_psbt* psbt, uint8_t** output, size_t* output_len)
{
    JADE_ASSERT(psbt);
    JADE_INIT_OUT_PPTR(output);
    JADE_INIT_OUT_SIZE(output_len);

    // Serialise updated psbt
    size_t psbt_len_out = 0;
    if (wally_psbt_get_length(psbt, 0, &psbt_len_out) != WALLY_OK) {
        return false;
    }

    uint8_t* psbt_bytes_out = JADE_MALLOC_PREFER_SPIRAM(psbt_len_out);
    size_t written = 0;
    if (wally_psbt_to_bytes(psbt, 0, psbt_bytes_out, psbt_len_out, &written) != WALLY_OK || written != psbt_len_out) {
        free(psbt_bytes_out);
        return false;
    }

    // Return allocated buffer
    *output = psbt_bytes_out;
    *output_len = psbt_len_out;
    return true;
}

void sign_psbt_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    // We expect a current message to be present
    ASSERT_CURRENT_MESSAGE(process, "sign_psbt");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    CHECK_NETWORK_CONSISTENT(process);

    struct wally_psbt* psbt = NULL;

    {
        // psbt must be sent as bytes
        const uint8_t* bytes = NULL;
        size_t bytes_len = 0;
        rpc_get_bytes_ptr("psbt", &params, &bytes, &bytes_len);
        if (!bytes || !bytes_len) {
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract psbt bytes from parameters");
            goto cleanup;
        }

        // Parse to wally structure
        if (!deserialise_psbt(bytes, bytes_len, &psbt)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract psbt from passed bytes");
            goto cleanup;
        }
        jade_process_call_on_exit(process, jade_wally_free_psbt_wrapper, psbt);
    }

    // Sign the psbt - parameter updated with any signatures
    const char* errmsg = NULL;
    const bool is_qr = false;
    const int errcode = sign_psbt(process, &params, network_id, psbt, is_qr, &errmsg);
    if (errcode) {
        jade_process_reject_message(process, errcode, errmsg);
        goto cleanup;
    }

    // Serialise signed psbt
    uint8_t* bytes = NULL;
    size_t bytes_len = 0;
    if (!serialise_psbt(psbt, &bytes, &bytes_len) || !bytes_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to serialise sign psbt");
        goto cleanup;
    }
    jade_process_free_on_exit(process, bytes);

    // Send as cbor message - maybe split over N messages if the result is large
    char original_id[MAXLEN_ID + 1];
    size_t original_id_len = 0;
    rpc_get_id(&process->ctx.value, original_id, sizeof(original_id), &original_id_len);

    const int nmsgs = ((bytes_len - 1) / PSBT_OUT_CHUNK_SIZE) + 1;
    uint8_t* const msgbuf = JADE_MALLOC(MAX_OUTPUT_MSG_SIZE);
    uint8_t* chunk = bytes;
    for (size_t imsg = 0; imsg < nmsgs; ++imsg) {
        JADE_ASSERT(chunk < bytes + bytes_len);
        const size_t remaining = bytes + bytes_len - chunk;
        const size_t chunk_len = remaining < PSBT_OUT_CHUNK_SIZE ? remaining : PSBT_OUT_CHUNK_SIZE;
        const size_t seqnum = imsg + 1;
        jade_process_reply_to_message_bytes_sequence(
            &process->ctx, seqnum, nmsgs, chunk, chunk_len, msgbuf, MAX_OUTPUT_MSG_SIZE);
        chunk += chunk_len;

        if (seqnum < nmsgs) {
            // Await a 'get_extended_data' message
            jade_process_load_in_message(process, true);
            if (!IS_CURRENT_MESSAGE(process, "get_extended_data")) {
                // Protocol error
                jade_process_reject_message(
                    process, CBOR_RPC_PROTOCOL_ERROR, "Unexpected message, expecting 'get_extended_data'");
                free(msgbuf);
                goto cleanup;
            }

            // Sanity check extended-data payload fields
            GET_MSG_PARAMS(process);
            if (!check_extended_data_fields(&params, original_id, "sign_psbt", seqnum + 1, nmsgs)) {
                // Protocol error
                jade_process_reject_message(
                    process, CBOR_RPC_PROTOCOL_ERROR, "Mismatched fields in 'get_extended_data' message");
                free(msgbuf);
                goto cleanup;
            }
        }
    }
    free(msgbuf);

    JADE_LOGI("Success");

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD
