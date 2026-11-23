#ifndef SELFCHECK_H_
#define SELFCHECK_H_

#include <sdkconfig.h>
#ifdef CONFIG_DEBUG_MODE
#include "jade_assert.h"
#include "keychain.h"
#include "process.h"

#define FAIL()                                                                                                         \
    do {                                                                                                               \
        JADE_LOGE("SELFCHECK FAILURE@%d", __LINE__);                                                                   \
        return false;                                                                                                  \
    } while (false)

static const char TEST_MNEMONIC[] = "fish inner face ginger orchard permit useful method fence kidney chuckle party "
                                    "favorite sunset draw limb science crane oval letter slot invite sadness banana";

#endif /* CONFIG_DEBUG_MODE */
#endif /* SELFCHECK_H_ */
