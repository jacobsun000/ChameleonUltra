/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "transport.h"
#include "authenticator.h"
static unsigned owner;
bool auth_transport_claim(unsigned next) {
    if (owner && owner != next)
        return false;
    owner = next;
    return true;
}
void auth_transport_release(unsigned previous) {
    if (owner == previous) {
        authenticator_end_transaction();
        owner = 0;
    }
}
