#ifndef __CORE_MULTISIG_H
#define __CORE_MULTISIG_H

#include "bitcoin/multisig_crypto.h"
#include "error.h"

/* Open the card-bound session for the descriptor store: the EIP-1581 identity root, then the
 * encryption key and search blob derived from it. Wipe with multisig_crypto_wipe() when the
 * session ends. */
app_err_t core_multisig_session_open(multisig_crypto_t* m);

void core_multisig_import();
void core_multisig_browse();
void core_multisig_export();
void core_multisig_verify();
void core_multisig_delete();

#endif
