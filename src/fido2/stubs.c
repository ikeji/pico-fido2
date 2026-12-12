/*
 * Stubs for disabled applets/modules (cbor_vendor, management, piv)
 * in minimal FIDO2 + OpenPGP builds.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ctap.h"
#include "management.h"

/* Disabled FIDO vendor CBOR (cbor_vendor.c) */
mse_t mse = { .init = false };

int mse_decrypt_ct(uint8_t *data, size_t len) {
    (void) data;
    (void) len;
    return -1;
}

int cbor_vendor(const uint8_t *data, size_t len) {
    (void) data;
    (void) len;
    return CTAP2_ERR_UNSUPPORTED_OPTION;
}

/* Disabled YubiKey Management applet (management.c) */
bool cap_supported(uint16_t cap) {
    (void) cap;
    return true;
}

int man_get_config(void) {
    return 0;
}

int cmd_read_config(void) {
    return 0x6D00; /* SW_INS_NOT_SUPPORTED */
}

/* Disabled OATH / OTP applets (oath.c, otp.c) */
const uint8_t oath_aid[] = {
    7,
    0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01
};

void init_otp(void) {
}

/* Disabled PIV applet (piv.c) — referenced by openpgp.c / cmd_get_data.c */
bool is_gpg = true;
bool has_pwpiv = false;
uint8_t session_pwpiv[32] = { 0 };
