#include <stdlib.h>
#include <string.h>

#include "jade_assert.h"
#include "jade_wally_verify.h"
#include "selfcheck.h"
#include "utils/malloc_ext.h"
#include "utils/psbt.h"

#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_transaction.h>

// Defined in main/process/sign_psbt.c
bool serialise_psbt(const struct wally_psbt* psbt, uint8_t** output, size_t* output_len);

// clang-format off
// Two p2wpkh inputs, each with a previous tx and a witness utxo
// (tests/rpc/data/sign_psbt/psbt_ss_p2wpkh.json, as signed)
static const char PSBT_P2WPKH[]
    = "cHNidP8BAJoCAAAAAj4cA2HgL119YjhthgBypOlxLG6ASFUL934Iw2nG65CiAQAAAAD9////b2FVdMzDyOyzTQoR3kAdfKnn+B5uAy/pllGj"
      "OqgCrQkAAAAAAP3///8CqGEAAAAAAAAWABQgt7oc4uSLE6Vbb+LgtKi9fqKribgSAAAAAAAAFgAU37AW0TPnkvowl3msDdLsOo1HMeJxAAAA"
      "AAEAiAIAAAABUUPw7Yv2W+++dLDuqG700OHjbWtFiM33fUNSEu+QfJgBAAAAFxYAFGnW2fMRej4hqhVcF/9sn7f6t4Bf/f///wJGQwUqAQAA"
      "ABYAFHuTGdMpy2fwsY8W4Kaa9PKTvulrECcAAAAAAAAWABQBG/s8uaMjY4rb4aGprTyDfpRSEnAAAAABAR8QJwAAAAAAABYAFAEb+zy5oyNj"
      "itvhoamtPIN+lFISIgICoP5+TCusvtQtaMvBlYK3/FSZDasMRP5CVg5BoGg3SmVHMEQCIAOzZlK6BBFNxgt5tBQWL08sXv+fqq2F1DRwWPX6"
      "8sqBAiBqMjG8giwZ64QrO2xho5J4hm49UPDeNO8Hwdb7kOZcYgEiBgKg/n5MK6y+1C1oy8GVgrf8VJkNqwxE/kJWDkGgaDdKZRhZ0fOwVAAA"
      "gAEAAIAAAACAAAAAAAEAAAAAAQBxAgAAAAEpur5U+GFAQp66C6zjuzcieqqzqS/mD54at3j41qDqaAAAAAAA/f///wIgTgAAAAAAABYAFPqr"
      "pNgrkjcRmEN7xvx/mVg0/fJaXp4FKgEAAAAWABSIy2AWfM0g/lsRZ5GyPALdeE7vK3AAAAABAR8gTgAAAAAAABYAFPqrpNgrkjcRmEN7xvx/"
      "mVg0/fJaIgICFRR4x6UauzncgLw1Ix67bk1oH2ipVcfCo36gqkQV/mlHMEQCIDyXCMrt/et7/Fk8abiFBx8VOd52IRirzneUIoz7DKdYAiBx"
      "fAayH6mrFKsfa7/uBGURO8w9xVh0hUVDdTC9wH/jZgEiBgIVFHjHpRq7OdyAvDUjHrtuTWgfaKlVx8KjfqCqRBX+aRhZ0fOwVAAAgAEAAIAA"
      "AACAAAAAAAIAAAAAACICA6efRF03uaxDdJwYfai/BHRkWpLJdhpBdTyTKKDxVV5cGFnR87BUAACAAQAAgAAAAIABAAAAAQAAAAA=";

// Two p2sh-p2wpkh inputs: the redeem scripts are needed to finalize
// (tests/rpc/data/sign_psbt/psbt_ss_p2sh_p2wpkh.json, as signed)
static const char PSBT_P2SH_P2WPKH[]
    = "cHNidP8BAJ4CAAAAAlFD8O2L9lvvvnSw7qhu9NDh421rRYjN931DUhLvkHyYAAAAAAD9////No3DFEK3aezgBnGeSwA3C7wLJKw5bQWSgr6x"
      "uJbofAABAAAAAP3///8CqGEAAAAAAAAZdqkULP4ml/3ndoZ9B8TQpN0ZgeRRs8CIrIYSAAAAAAAAF6kU07p1L/hsgqBWftlbx91j2dr1FFWH"
      "cAAAAAABAIoCAAAAATaNwxRCt2ns4AZxnksANwu8CySsOW0FkoK+sbiW6HwAAAAAABcWABR+GZa+4SbIBT7nW3LaQl6NJqiXY/3///8CIE4A"
      "AAAAAAAXqRQV67Gvz0u47xqirrjjbJT82GWcDoe+cAUqAQAAABepFLSITplN7pX6EyP56QyKftZbi68ch28AAAABASAgTgAAAAAAABepFBXr"
      "sa/PS7jvGqKuuONslPzYZZwOhyICAlnc1eI0TmqwIfGvLSDFmP+PUJ1DzeiGqDt5MrArMyRiRzBEAiAOLSAGA9+y4sVHyVgr6WtwECbrNbXf"
      "pppJQIstEnItCgIgDgMMc1McR1qZCAoRxBJpl8xPM51cdLbSWAHpZZmwBDwBAQQWABQTjqY3n2Qu72rQLKGOSdDX4yXA5yIGAlnc1eI0Tmqw"
      "IfGvLSDFmP+PUJ1DzeiGqDt5MrArMyRiGFnR87AxAACAAQAAgAAAAIAAAAAAAwAAAAABAHMCAAAAAcyMjmdvpY6vRP6r5aHHB6++9+zpmPC2"
      "ypAySOJhGrECAAAAAAD9////AlrFBSoBAAAAF6kU++6F2n/4lNpvNnd+dgEimu8bXS2HECcAAAAAAAAXqRQ/r5Y3uAZEsk1Mxk+tYFdTvKzf"
      "GoduAAAAAQEgECcAAAAAAAAXqRQ/r5Y3uAZEsk1Mxk+tYFdTvKzfGociAgMVRIHfeMNAZ63Wwr6y1XQQGHCPaHt1T0Hh5Y0a1a0XjUcwRAIg"
      "NBzA/mNcFow4cLjfN2APTesBdX+DxM9oKRT2vJDXu3MCIAnSNhMl9v/bO4z7lMdzsecuLuvAycLaW6KORSKCz1KAAQEEFgAUeXsFsIldpimK"
      "nQcT7XIxAYNPttwiBgMVRIHfeMNAZ63Wwr6y1XQQGHCPaHt1T0Hh5Y0a1a0XjRhZ0fOwMQAAgAEAAIAAAACAAAAAAAIAAAAAACICApZtsnM4"
      "4m4frrBeCeF/TRI4jIERMeqLAGMve8365LRuGFnR87AxAACAAQAAgAAAAIABAAAAAQAAAAA=";

// 2of2 p2wsh multisig with global xpubs and a multisig change output
// (tests/rpc/data/sign_psbt/psbt_tm_multisig_segwit.json, as signed)
static const char PSBT_P2WSH_MULTISIG[]
    = "cHNidP8BAIACAAAAAQazNELvsm6iX5o+6cr0I6JCWsgDakdSN9WRJSBEG6XZAQAAAAD9////ArIlAAAAAAAAIgAgyJa9vU0gvWxFIP3jlVXX"
      "Jb2ewqBTaP6baxkVOPi00OLoAwAAAAAAABl2qRRZytpQMUyCnhn1p3hvjuDUmH9CnYisRMokAE8BBDWHzwTj68x5gAAAArsAyZHqfBlNK/0B"
      "BGibkj8eVFpboy0jIFuTjiuYaefPAzLk+Sx6z3gH5NjE4oMGlqOOhPI8l37nXck/kwngSZLxFOPrzHkwAACAAQAAgAAAAIACAACATwEENYfP"
      "BID4TJOAAAAC+p/zulHJzyCeQannBsz9ApzbjzXN5meJF4vrvaZExycCeBjuYBltaWJlY4UYwk5e1ZGNV6sgHFOEDENF82VDQuwUCltC9jAA"
      "AIABAACAAAAAgAIAAIAAAQCAAgAAAAFGpYJPmHuXc0VHIdazpB7ttNUS7ZgbQv7XKre8RbFrPgEAAAAA/f///wLoAwAAAAAAABl2qRRZytpQ"
      "MUyCnhn1p3hvjuDUmH9CnYisUyoAAAAAAAAiACAugk+6Y1Jb5j3P2rHi9wTrsVRgD+mSWMPKzH8IPVBXo9TJJAABAStTKgAAAAAAACIAIC6C"
      "T7pjUlvmPc/aseL3BOuxVGAP6ZJYw8rMfwg9UFejIgICwO1fHHINPdU3O3xmdU/ddox+4b5y18xP2fl9rTXnkPtHMEQCIEI1Aoiw2zTCWeLZ"
      "vvL+ZJI+qww5e2srQL9GqtPVSLOnAiAUkcEto7WDrmgxNmqfRTVQrXrQc5Ncs+jxvSFbmnF2/gEiAgOw7LTEHIN3VBARPdn4JrRQEyVIM66D"
      "KKgrwQU/HopkikcwRAIgCqdb4FFk+OK95KkyqoxhSIuZPL54NAWDSXunNnhACq4CIEQ1zl+DUE/X0/72sFPH9cHOTt3Nf9DQREopcxuJEZMt"
      "AQEDBAEAAAABBUdSIQLA7V8ccg091Tc7fGZ1T912jH7hvnLXzE/Z+X2tNeeQ+yEDsOy0xByDd1QQET3Z+Ca0UBMlSDOugyioK8EFPx6KZIpS"
      "riIGA7DstMQcg3dUEBE92fgmtFATJUgzroMoqCvBBT8eimSKHOPrzHkwAACAAQAAgAAAAIACAACAAQAAAAAAAAAiBgLA7V8ccg091Tc7fGZ1"
      "T912jH7hvnLXzE/Z+X2tNeeQ+xwKW0L2MAAAgAEAAIAAAACAAgAAgAEAAAAAAAAAAAEBR1IhAiex2/haSAkUi/VcV/TQy2g6rLlY/Ux8VT1j"
      "QVsiR4CNIQL34yve2FeKPpnntrgVYq6PF7V+vWHjSmStP15pKGl6sVKuIgIC9+Mr3thXij6Z57a4FWKujxe1fr1h40pkrT9eaShperEc4+vM"
      "eTAAAIABAACAAAAAgAIAAIABAAAAAQAAACICAiex2/haSAkUi/VcV/TQy2g6rLlY/Ux8VT1jQVsiR4CNHApbQvYwAACAAQAAgAAAAIACAACA"
      "AQAAAAEAAAAAAA==";

// Two p2tr keypath inputs and a p2tr change output
// (tests/rpc/data/sign_psbt/psbt_ss_p2tr_default_all.json, as signed)
static const char PSBT_P2TR[]
    = "cHNidP8BAKkCAAAAAsBUOH7ilFemC5gyl0dn0N/SXzeH1JEmxJ3XbaapO0AuAAAAAAD9////PQ4v7Xsdbn9GH/be1HOd71Tp/Yebr4ho9BEH"
      "uTXpdrYAAAAAAP3///8CmgsAAAAAAAAiUSDNDB9EWLVomV2CdG/3NJp0PhU4sFOL8pGWMSYLIX6TlZg6AAAAAAAAGXapFCz+Jpf953aGfQfE"
      "0KTdGYHkUbPAiKwAAAAAAAEAXwIAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEAAAAAAVH/////ARAnAAAAAAAAIlEgtxqn"
      "nKsK4tg7gtRMvcI/XcyjeX6LpiLE5FqPfc4oug4AAAAAAQErECcAAAAAAAAiUSC3Gqecqwri2DuC1Ey9wj9dzKN5foumIsTkWo99zii6DgET"
      "QASrTq0mtPkyKjqASQIq7eRbkd0jTff5fpEMdmXrMi6DEjhDzhwgLn9XYkgMbjG08E3IjuAyjkyQB8RlHq72qX8hFvZYCC1/XsRm1hIgrtFC"
      "k5HXvt+PA0KMnX5AYtgONzRaGQBZ0fOwVgAAgAEAAIAAAACAAAAAAAAAAAABFyD2WAgtf17EZtYSIK7RQpOR177fjwNCjJ1+QGLYDjc0WgAB"
      "AF8CAAAAAQICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAAAAAAFR/////wEQJwAAAAAAACJRIAHMD7abMFq+LjJUuWtRUZ4VYIi9"
      "n8177irlMiPwzfxtAAAAAAEBKxAnAAAAAAAAIlEgAcwPtpswWr4uMlS5a1FRnhVgiL2fzXvuKuUyI/DN/G0BAwQBAAAAARNBInflQKDcPwaJ"
      "SKdQ1pDIlLVSqH/uIqBE3yUAmXKeuVkBr6ItSNDEVRJz1kJbNC3BkZlT8ia2yoOEVzqlmYLkuAEhFu+1/K0urmFgiK7oT1v17Mdlz/jXvO9l"
      "7CF+7oF/DR6RGQBZ0fOwVgAAgAEAAIAAAACAAAAAAAEAAAABFyDvtfytLq5hYIiu6E9b9ezHZc/417zvZewhfu6Bfw0ekQABBSCrxwspnBrR"
      "5U1nqLH/MbjjR9cKIfy4hx0QkhPxB/dtUCEHq8cLKZwa0eVNZ6ix/zG440fXCiH8uIcdEJIT8Qf3bVAZAFnR87BWAACAAQAAgAAAAIABAAAA"
      "AQAAAAAA";

// PSBT v2, one p2pkh input: the previous tx is its only utxo data
// (tests/rpc/data/sign_psbt/psbt_ss_p2pkh_v2.json, as signed)
static const char PSBT_V2_P2PKH[]
    = "cHNidP8BAgQCAAAAAQMEbgAAAAEEAQEBBQECAQYBAwH7BAIAAAAAAQB3AgAAAAHY6SsxiH2K9BJppD64IrPYzrSdNPGHSk7bLYzcF+v70wAA"
      "AAAA/f///wKAlpgAAAAAABl2qRQs/iaX/ed2hn0HxNCk3RmB5FGzwIiswlVtKQEAAAAZdqkUfV1//E9NHq+fMhRLomJ47vn4BCiIrG4AAAAi"
      "AgO8N1rcOAMJK1lnztmTakg4K/upPWpCj5/IhqykOh/GDUcwRAIgSLBikjtgwq5BkupagSeXNZ50ibtM+z+uNgjFPboq17MCIG04DsNrSzCA"
      "swRNPuRz7oC2R2w8wqvOLjcShKl5+4kLASIGA7w3Wtw4AwkrWWfO2ZNqSDgr+6k9akKPn8iGrKQ6H8YNGFnR87AsAACAAQAAgAAAAIAAAAAA"
      "AAAAAAEOIC5zJNAJZqMzboxg5OBf7kzwn+I7VeAIFpsO2+mj9PLxAQ8EAAAAAAEQBP3///8AAQMI6AMAAAAAAAABBBYAFMFTlH043MxyOJR+"
      "2y7OqaQgqf0eACICAw4e0bGM8AblsiGnNi2CE2+3k2ClAvbIoMykbOFaGws2GFnR87AsAACAAQAAgAAAAIABAAAAAQAAAAEDCLqRmAAAAAAA"
      "AQQZdqkUyAKdZsujq0/fhfXgf5wr/ZHBMFyIrAA=";
// PSBT v2, one p2wsh miniscript input: or_d(pk(A),and_v(v:pkh(B),older(10))), signed by A.
// The witness script has a key hash, so the bip32 derivations are needed to finalize.
// (created and signed with Bitcoin Core)
static const char PSBT_V2_P2WSH_MINISCRIPT[]
    = "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQEBBQECAfsEAgAAAAABAI8CAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/////wJR"
      "AP7///8CAPIFKgEAAAAiACDwbxsXI2slzGoS7j3DtSqdYmtThZrL0yKcyLdk32UV7gAAAAAAAAAAJmokqiGp7eL2HD9x0d79P6mZ36NpU3Vc"
      "aQaJeZlitIvr2DaXToz5AAAAAAEBKwDyBSoBAAAAIgAg8G8bFyNrJcxqEu49w7UqnWJrU4Way9MinMi3ZN9lFe4iAgOPFhPjLTQ3HfT44ZIG"
      "NQJdbxK+7NzrxW2AEOclWYWKgUcwRAIgfvekLFbmrqEdILVy+m+aVg620G+jHOeQdTIWLaNxgLECIFEZB5UBT31wz7VSJSlQpylvl2+hmyEq"
      "K6R6l8RTIyJbAQEFQSEDjxYT4y00Nx30+OGSBjUCXW8Svuzc68VtgBDnJVmFioGsc2R2qRR8V7I4NQo5KKwknsjCNpOb19l2R4itWrJoIgYD"
      "jxYT4y00Nx30+OGSBjUCXW8Svuzc68VtgBDnJVmFioEYfzQpTVQAAIABAACAAAAAgAAAAAAAAAAAIgYD/Fbow7JjUOKuIJmOploBMiCqIowg"
      "PqHg6N4dojXq7OYYseH2aVQAAIABAACAAAAAgAAAAAAAAAAAAQ4geChQdR0hwVmXNm5+nn0V1fia1wJ4vOFo0JlB9f6Vs9wBDwQAAAAAARAE"
      "/f///wABAwgA4fUFAAAAAAEEFgAUL7my16+4JYRZlOBmxOw9xCavRa4AAQFBIQLX0WSBnB6OL1+cIC7i6xud4co0Gxfgmy+sEWsVCfkNVqxz"
      "ZHapFPT+87VqAr3VbqBLUpAgQ+823dENiK1asmgiAgLX0WSBnB6OL1+cIC7i6xud4co0Gxfgmy+sEWsVCfkNVhh/NClNVAAAgAEAAIAAAACA"
      "AQAAAAAAAAAiAgNJfwtJL5Xvmp+iyhCHeES/BpkTBRM9jKUW1tPmLOvMiRix4fZpVAAAgAEAAIAAAACAAQAAAAAAAAABAwhcChAkAQAAAAEE"
      "IgAgep2Z0J48uhcuHE2Tb+R7Dc8In61g69DYdODirC56kKwA";
// clang-format on

typedef struct {
    const char* psbt; // Signed, base64
    // Whether an input script has a key hash. If so the bip32 derivations must
    // be kept. libwally cannot finalize these scripts, so that is not tested.
    bool has_key_hash;
} psbt_trim_test_t;

static const psbt_trim_test_t psbt_trim_tests[] = {
    { PSBT_P2WPKH, false },
    { PSBT_P2SH_P2WPKH, false },
    { PSBT_P2WSH_MULTISIG, false },
    { PSBT_P2TR, false },
    { PSBT_V2_P2PKH, false },
    { PSBT_V2_P2WSH_MINISCRIPT, true },
};

static bool parse_test_psbt(const char* base64, struct wally_psbt** psbt_out)
{
    const uint32_t flags = WALLY_PSBT_PARSE_FLAG_STRICT;
    return wally_psbt_from_base64(base64, flags, psbt_out) == WALLY_OK && *psbt_out;
}

static bool psbts_are_equal(const struct wally_psbt* lhs, const struct wally_psbt* rhs)
{
    uint8_t* lhs_bytes = NULL;
    uint8_t* rhs_bytes = NULL;
    size_t lhs_len = 0, rhs_len = 0;
    const bool ret = serialise_psbt(lhs, &lhs_bytes, &lhs_len) && serialise_psbt(rhs, &rhs_bytes, &rhs_len)
        && lhs_len == rhs_len && !memcmp(lhs_bytes, rhs_bytes, lhs_len);
    free(lhs_bytes);
    free(rhs_bytes);
    return ret;
}

// Finalize a copy of the psbt and return the resulting network tx
static bool finalize_to_tx_bytes(const struct wally_psbt* psbt, uint8_t** output, size_t* output_len)
{
    struct wally_psbt* final = NULL;
    struct wally_tx* tx = NULL;
    size_t tx_len = 0;
    bool ret = false;

    *output = NULL;
    *output_len = 0;
    if (wally_psbt_clone_alloc(psbt, 0, &final) == WALLY_OK && wally_psbt_finalize(final, 0) == WALLY_OK
        && wally_psbt_extract(final, WALLY_PSBT_EXTRACT_FINAL, &tx) == WALLY_OK
        && wally_tx_get_length(tx, WALLY_TX_FLAG_USE_WITNESS, &tx_len) == WALLY_OK && tx_len) {
        *output = JADE_MALLOC(tx_len);
        ret = wally_tx_to_bytes(tx, WALLY_TX_FLAG_USE_WITNESS, *output, tx_len, output_len) == WALLY_OK
            && *output_len == tx_len;
    }
    JADE_WALLY_VERIFY(wally_tx_free(tx));
    JADE_WALLY_VERIFY(wally_psbt_free(final));
    return ret;
}

// Check that nothing which should have been removed remains, that the only
// previous txs left are those of inputs with no witness utxo, and that the
// only bip32 derivations left are those of inputs with a key hash.
static bool is_trimmed(const struct wally_psbt* signed_psbt, const struct wally_psbt* trimmed, const bool has_key_hash)
{
    if (trimmed->global_xpubs.num_items || trimmed->num_inputs != signed_psbt->num_inputs
        || trimmed->num_outputs != signed_psbt->num_outputs) {
        return false;
    }
    for (size_t i = 0; i < trimmed->num_inputs; ++i) {
        const struct wally_psbt_input* const input = &trimmed->inputs[i];
        const struct wally_psbt_input* const original = &signed_psbt->inputs[i];
        size_t len = 0;
        if (!input->witness_utxo != !original->witness_utxo) {
            return false; // Witness utxo added or removed
        }
        if (input->witness_utxo ? input->utxo != NULL : !input->utxo != !original->utxo) {
            return false; // Redundant previous tx kept, or the only utxo data removed
        }
        if (wally_psbt_get_input_taproot_internal_key_len(trimmed, i, &len) != WALLY_OK || len
            || input->taproot_leaf_hashes.num_items || input->taproot_leaf_paths.num_items) {
            return false; // Taproot key or key origin kept
        }
        if (input->keypaths.num_items != (has_key_hash ? original->keypaths.num_items : 0)) {
            return false; // Key origin kept, or removed when it is needed to finalize
        }
    }
    for (size_t i = 0; i < trimmed->num_outputs; ++i) {
        const struct wally_psbt_output* const output = &trimmed->outputs[i];
        size_t redeem_len = 0, witness_len = 0, key_len = 0;
        if (wally_psbt_get_output_redeem_script_len(trimmed, i, &redeem_len) != WALLY_OK || redeem_len
            || wally_psbt_get_output_witness_script_len(trimmed, i, &witness_len) != WALLY_OK || witness_len
            || wally_psbt_get_output_taproot_internal_key_len(trimmed, i, &key_len) != WALLY_OK || key_len
            || output->taproot_tree.num_items || output->keypaths.num_items || output->taproot_leaf_hashes.num_items
            || output->taproot_leaf_paths.num_items) {
            return false; // Output script or key origin kept
        }
    }
    return true;
}

// A fully signed psbt, once trimmed, must still give the wallet app what it
// needs to broadcast the tx - whether the app combines the reply with the
// psbt it sent us, or finalizes the reply directly.
static bool test_psbt_trim(const psbt_trim_test_t* test)
{
    struct wally_psbt* signed_psbt = NULL;
    struct wally_psbt* unsigned_psbt = NULL;
    struct wally_psbt* trimmed = NULL;
    struct wally_psbt* reparsed = NULL;
    uint8_t* signed_bytes = NULL;
    uint8_t* trimmed_bytes = NULL;
    uint8_t* signed_tx = NULL;
    uint8_t* trimmed_tx = NULL;
    size_t signed_len = 0, trimmed_len = 0, signed_tx_len = 0, trimmed_tx_len = 0;
    const uint32_t parse_flags = WALLY_PSBT_PARSE_FLAG_STRICT | WALLY_PSBT_PARSE_FLAG_COMPLETE;
    bool ret = false;

    if (!parse_test_psbt(test->psbt, &signed_psbt) || wally_psbt_clone_alloc(signed_psbt, 0, &trimmed) != WALLY_OK
        || wally_psbt_clone_alloc(signed_psbt, 0, &unsigned_psbt) != WALLY_OK) {
        goto cleanup;
    }

    // Recreate the psbt as the wallet app holds it, ie. before it was signed
    for (size_t i = 0; i < unsigned_psbt->num_inputs; ++i) {
        struct wally_psbt_input* const input = &unsigned_psbt->inputs[i];
        JADE_WALLY_VERIFY(wally_map_clear(&input->signatures));
        JADE_WALLY_VERIFY(wally_psbt_input_set_taproot_signature(input, NULL, 0));
    }
    if (psbts_are_equal(unsigned_psbt, signed_psbt)) {
        goto cleanup; // Test data is not signed
    }

    psbt_trim(trimmed);

    // What should be removed has been, and the result is smaller
    if (!is_trimmed(signed_psbt, trimmed, test->has_key_hash)
        || !serialise_psbt(signed_psbt, &signed_bytes, &signed_len)
        || !serialise_psbt(trimmed, &trimmed_bytes, &trimmed_len) || trimmed_len >= signed_len) {
        goto cleanup;
    }

    // The result is a valid psbt which is unchanged by trimming it again
    if (wally_psbt_from_bytes(trimmed_bytes, trimmed_len, parse_flags, &reparsed) != WALLY_OK || !reparsed) {
        goto cleanup;
    }
    psbt_trim(reparsed);
    if (!psbts_are_equal(reparsed, trimmed)) {
        goto cleanup;
    }

    // Finalizing the result as-is gives the same tx as finalizing the full psbt
    if (!test->has_key_hash
        && (!finalize_to_tx_bytes(signed_psbt, &signed_tx, &signed_tx_len)
            || !finalize_to_tx_bytes(trimmed, &trimmed_tx, &trimmed_tx_len) || signed_tx_len != trimmed_tx_len
            || memcmp(signed_tx, trimmed_tx, signed_tx_len))) {
        goto cleanup;
    }

    // Combining the result with the unsigned psbt gives the full signed psbt
    if (wally_psbt_combine(unsigned_psbt, trimmed) != WALLY_OK || !psbts_are_equal(unsigned_psbt, signed_psbt)) {
        goto cleanup;
    }

    ret = true;

cleanup:
    free(signed_bytes);
    free(trimmed_bytes);
    free(signed_tx);
    free(trimmed_tx);
    JADE_WALLY_VERIFY(wally_psbt_free(signed_psbt));
    JADE_WALLY_VERIFY(wally_psbt_free(unsigned_psbt));
    JADE_WALLY_VERIFY(wally_psbt_free(trimmed));
    JADE_WALLY_VERIFY(wally_psbt_free(reparsed));
    return ret;
}

// A PSET must be returned as it was given
static bool test_psbt_trim_ignores_pset(void)
{
    struct wally_psbt* psbt = NULL;
    struct wally_psbt* pset = NULL;
    bool ret = false;

    // Give an empty PSET the xpubs from a PSBT, which would otherwise be removed
    if (parse_test_psbt(PSBT_P2WSH_MULTISIG, &psbt) && psbt->global_xpubs.num_items
        && wally_psbt_init_alloc(2, 0, 0, 0, WALLY_PSBT_INIT_PSET, &pset) == WALLY_OK
        && wally_map_combine(&pset->global_xpubs, &psbt->global_xpubs) == WALLY_OK) {
        psbt_trim(pset);
        ret = pset->global_xpubs.num_items == psbt->global_xpubs.num_items;
    }
    JADE_WALLY_VERIFY(wally_psbt_free(psbt));
    JADE_WALLY_VERIFY(wally_psbt_free(pset));
    return ret;
}

bool debug_selfcheck(jade_process_t* process)
{
    for (size_t i = 0; i < sizeof(psbt_trim_tests) / sizeof(psbt_trim_tests[0]); ++i) {
        if (!test_psbt_trim(&psbt_trim_tests[i])) {
            JADE_LOGE("psbt_trim test %u failed", (unsigned)i);
            FAIL();
        }
    }
    if (!test_psbt_trim_ignores_pset()) {
        FAIL();
    }
    return true;
}
