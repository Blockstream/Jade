#ifndef _LIBJADE_SELFCHECK_UTILS_H_
#define _LIBJADE_SELFCHECK_UTILS_H_

#include "selfcheck.h"

// Set the standard test wallet
static inline __attribute__((unused)) bool selfcheck_set_test_mnemonic(
    jade_process_t* process, const bool do_set, const bool is_temporary)
{
    JADE_ASSERT(process);

    keychain_t keydata = { 0 };
    if (!keychain_derive_from_mnemonic(TEST_MNEMONIC, NULL, &keydata)) {
        return false;
    }
    if (do_set) {
        keychain_set(&keydata, process->ctx.source, is_temporary);
    }
    return true;
}

#endif /* _LIBJADE_SELFCHECK_UTILS_H_ */
