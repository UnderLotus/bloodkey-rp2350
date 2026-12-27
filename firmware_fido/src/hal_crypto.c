/*
 * Hardware-backed crypto HAL for bloodkey-rp2350 using mbedTLS 3.6.x.
 *
 * Supplies a bounds-safe mbedtls_hardware_poll() backed by RP2350 pico_rand
 * (TRNG + boot random; avoids the length-overflow bug in SDK pico_mbedtls.c).
 * Fail-closed: if seeding or any crypto step fails, no output/signature is emitted.
 */

#include "hal_crypto.h"

#include <string.h>
#include "pico/rand.h"

#include "mbedtls/aes.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

static mbedtls_entropy_context  s_entropy;
static mbedtls_ctr_drbg_context s_ctr_drbg;
static int                      s_crypto_ready = 0;

/* Bounds-safe entropy hook for MBEDTLS_ENTROPY_HARDWARE_ALT. */
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    if (output == NULL || olen == NULL) {
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }
    *olen = 0;
    while (*olen < len) {
        uint64_t word = get_rand_64();
        size_t rem = len - *olen;
        size_t n = rem < sizeof(word) ? rem : sizeof(word);
        memcpy(output + *olen, &word, n);
        *olen += n;
    }
    return 0;
}

int hal_crypto_init(void) {
    static const uint8_t pers[] = "bloodkey-rp2350-ctap2-v1";

    if (s_crypto_ready) {
        return 0;
    }

    mbedtls_entropy_init(&s_entropy);
    mbedtls_ctr_drbg_init(&s_ctr_drbg);

    int ret = mbedtls_ctr_drbg_seed(&s_ctr_drbg,
                                    mbedtls_entropy_func,
                                    &s_entropy,
                                    pers,
                                    sizeof(pers) - 1u);
    if (ret != 0) {
        mbedtls_ctr_drbg_free(&s_ctr_drbg);
        mbedtls_entropy_free(&s_entropy);
        s_crypto_ready = 0;
        return ret;
    }

    /* Quick RNG health sanity check: fail-closed if 32 bytes are all zero. */
    uint8_t check[32];
    ret = mbedtls_ctr_drbg_random(&s_ctr_drbg, check, sizeof(check));
    uint8_t acc = 0;
    for (size_t i = 0; i < sizeof(check); i++) {
        acc |= check[i];
    }
    mbedtls_platform_zeroize(check, sizeof(check));
    if (ret != 0 || acc == 0) {
        mbedtls_ctr_drbg_free(&s_ctr_drbg);
        mbedtls_entropy_free(&s_entropy);
        s_crypto_ready = 0;
        return ret != 0 ? ret : -1;
    }

    s_crypto_ready = 1;
    return 0;
}

int hal_crypto_is_ready(void) {
    return s_crypto_ready;
}

uint8_t bky_hal_sha256(const uint8_t *data, size_t data_len, uint8_t *out32) {
    if (out32 == NULL || (data == NULL && data_len > 0)) {
        return 1u;
    }
    static const uint8_t empty = 0u;
    const uint8_t *src = (data != NULL) ? data : &empty;
    int ret = mbedtls_sha256(src, data_len, out32, 0);
    if (ret != 0) {
        mbedtls_platform_zeroize(out32, 32u);
        return 2u;
    }
    return 0u;
}

uint8_t bky_hal_random(uint8_t *out, size_t out_len) {
    if (!s_crypto_ready || out == NULL) {
        return 1u;
    }
    if (out_len == 0u) {
        return 0u;
    }
    int ret = mbedtls_ctr_drbg_random(&s_ctr_drbg, out, out_len);
    if (ret != 0) {
        mbedtls_platform_zeroize(out, out_len);
        return 2u;
    }
    return 0u;
}

uint8_t bky_hal_p256_keygen(uint8_t *priv32, uint8_t *pub_x32, uint8_t *pub_y32) {
    if (!s_crypto_ready || priv32 == NULL || pub_x32 == NULL || pub_y32 == NULL) {
        return 1u;
    }

    mbedtls_ecp_keypair kp;
    mbedtls_ecp_keypair_init(&kp);

    uint8_t pub65[65];
    size_t pub_len = 0u;
    uint8_t rc = 2u;

    int ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,
                                  &kp,
                                  mbedtls_ctr_drbg_random,
                                  &s_ctr_drbg);
    if (ret != 0) {
        goto cleanup;
    }

    ret = mbedtls_ecp_write_key_ext(&kp, &pub_len, priv32, 32u);
    if (ret != 0 || pub_len != 32u) {
        goto cleanup;
    }

    pub_len = 0u;
    ret = mbedtls_ecp_point_write_binary(&kp.MBEDTLS_PRIVATE(grp),
                                         &kp.MBEDTLS_PRIVATE(Q),
                                         MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &pub_len,
                                         pub65,
                                         sizeof(pub65));
    if (ret != 0 || pub_len != 65u || pub65[0] != 0x04u) {
        goto cleanup;
    }

    memcpy(pub_x32, pub65 + 1u, 32u);
    memcpy(pub_y32, pub65 + 33u, 32u);
    rc = 0u;

cleanup:
    if (rc != 0u) {
        mbedtls_platform_zeroize(priv32, 32u);
        mbedtls_platform_zeroize(pub_x32, 32u);
        mbedtls_platform_zeroize(pub_y32, 32u);
    }
    mbedtls_platform_zeroize(pub65, sizeof(pub65));
    mbedtls_ecp_keypair_free(&kp);
    return rc;
}

uint8_t bky_hal_p256_sign_digest(const uint8_t *priv32,
                                 const uint8_t *digest32,
                                 uint8_t *der_out,
                                 size_t der_cap,
                                 uint32_t *der_len) {
    if (der_len != NULL) {
        *der_len = 0u;
    }
    if (!s_crypto_ready || priv32 == NULL || digest32 == NULL ||
        der_out == NULL || der_len == NULL || der_cap < MBEDTLS_ECDSA_MAX_LEN) {
        return 1u;
    }

    mbedtls_ecp_keypair kp;
    mbedtls_ecdsa_context ecdsa;
    mbedtls_ecp_keypair_init(&kp);
    mbedtls_ecdsa_init(&ecdsa);

    uint8_t rc = 2u;
    size_t sig_len = 0u;

    int ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &kp, priv32, 32u);
    if (ret != 0) {
        goto cleanup;
    }

    ret = mbedtls_ecdsa_from_keypair(&ecdsa, &kp);
    if (ret != 0) {
        goto cleanup;
    }

    ret = mbedtls_ecdsa_write_signature(&ecdsa,
                                        MBEDTLS_MD_SHA256,
                                        digest32,
                                        32u,
                                        der_out,
                                        der_cap,
                                        &sig_len,
                                        mbedtls_ctr_drbg_random,
                                        &s_ctr_drbg);
    if (ret != 0 || sig_len == 0u || sig_len > der_cap) {
        goto cleanup;
    }

    *der_len = (uint32_t)sig_len;
    rc = 0u;

cleanup:
    if (rc != 0u) {
        mbedtls_platform_zeroize(der_out, der_cap);
        *der_len = 0u;
    }
    mbedtls_ecdsa_free(&ecdsa);
    mbedtls_ecp_keypair_free(&kp);
    return rc;
}

uint8_t bky_hal_p256_ecdh(const uint8_t *priv32, const uint8_t *peer_pub64, uint8_t *shared32) {
    if (!s_crypto_ready || priv32 == NULL || peer_pub64 == NULL || shared32 == NULL) {
        return 1u;
    }

    mbedtls_ecp_group grp;
    mbedtls_ecp_point q_peer;
    mbedtls_mpi d;
    mbedtls_mpi z;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q_peer);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);

    uint8_t pub65[65];
    uint8_t x32[32];
    uint8_t rc = 2u;

    pub65[0] = 0x04u;
    memcpy(pub65 + 1u, peer_pub64, 64u);

    int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_mpi_read_binary(&d, priv32, 32u);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecp_check_privkey(&grp, &d);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecp_point_read_binary(&grp, &q_peer, pub65, sizeof(pub65));
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecp_check_pubkey(&grp, &q_peer);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecdh_compute_shared(&grp, &z, &q_peer, &d,
                                      mbedtls_ctr_drbg_random, &s_ctr_drbg);
    if (ret != 0) {
        goto cleanup;
    }
    /* CTAP 2.0 Protocol 1: sharedSecret = SHA-256(32-byte big-endian X with leading zeros). */
    ret = mbedtls_mpi_write_binary(&z, x32, sizeof(x32));
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_sha256(x32, sizeof(x32), shared32, 0);
    if (ret != 0) {
        goto cleanup;
    }
    rc = 0u;

cleanup:
    if (rc != 0u) {
        mbedtls_platform_zeroize(shared32, 32u);
    }
    mbedtls_platform_zeroize(x32, sizeof(x32));
    mbedtls_platform_zeroize(pub65, sizeof(pub65));
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q_peer);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

uint8_t bky_hal_aes256_cbc(const uint8_t *key32, uint8_t encrypt,
                           const uint8_t *input, size_t in_len, uint8_t *output) {
    if (key32 == NULL || input == NULL || output == NULL ||
        in_len == 0u || (in_len % 16u) != 0u) {
        return 1u;
    }

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    uint8_t iv[16];
    memset(iv, 0, sizeof(iv));

    int ret = (encrypt != 0u)
                  ? mbedtls_aes_setkey_enc(&aes, key32, 256u)
                  : mbedtls_aes_setkey_dec(&aes, key32, 256u);
    if (ret == 0) {
        ret = mbedtls_aes_crypt_cbc(&aes,
                                    (encrypt != 0u) ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                                    in_len,
                                    iv,
                                    input,
                                    output);
    }

    mbedtls_platform_zeroize(iv, sizeof(iv));
    mbedtls_aes_free(&aes);
    if (ret != 0) {
        mbedtls_platform_zeroize(output, in_len);
        return 2u;
    }
    return 0u;
}

/* Zero-heap RFC 2104 HMAC-SHA-256 directly over mbedtls_sha256_context on stack. */
uint8_t bky_hal_hmac_sha256(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len, uint8_t *out32) {
    if (out32 == NULL || (key == NULL && key_len > 0u) || (data == NULL && data_len > 0u)) {
        return 1u;
    }

    static const uint8_t empty = 0u;
    const uint8_t *k_src = (key != NULL) ? key : &empty;
    const uint8_t *d_src = (data != NULL) ? data : &empty;

    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    memset(k_block, 0, sizeof(k_block));

    int ret = 0;
    if (key_len > 64u) {
        ret = mbedtls_sha256(k_src, key_len, k_block, 0);
    } else if (key_len > 0u) {
        memcpy(k_block, k_src, key_len);
    }

    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);

    if (ret == 0) {
        for (size_t i = 0u; i < 64u; i++) {
            ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
            opad[i] = (uint8_t)(k_block[i] ^ 0x5Cu);
        }
        ret = mbedtls_sha256_starts(&ctx, 0);
    }
    if (ret == 0) {
        ret = mbedtls_sha256_update(&ctx, ipad, sizeof(ipad));
    }
    if (ret == 0 && data_len > 0u) {
        ret = mbedtls_sha256_update(&ctx, d_src, data_len);
    }
    if (ret == 0) {
        ret = mbedtls_sha256_finish(&ctx, inner);
    }
    if (ret == 0) {
        ret = mbedtls_sha256_starts(&ctx, 0);
    }
    if (ret == 0) {
        ret = mbedtls_sha256_update(&ctx, opad, sizeof(opad));
    }
    if (ret == 0) {
        ret = mbedtls_sha256_update(&ctx, inner, sizeof(inner));
    }
    if (ret == 0) {
        ret = mbedtls_sha256_finish(&ctx, out32);
    }

    mbedtls_sha256_free(&ctx);
    mbedtls_platform_zeroize(k_block, sizeof(k_block));
    mbedtls_platform_zeroize(ipad, sizeof(ipad));
    mbedtls_platform_zeroize(opad, sizeof(opad));
    mbedtls_platform_zeroize(inner, sizeof(inner));

    if (ret != 0) {
        mbedtls_platform_zeroize(out32, 32u);
        return 2u;
    }
    return 0u;
}

int hal_crypto_selftest(void) {
    static const uint8_t msg[] = "bloodkey-rp2350-selftest";
    uint8_t priv[32], pub_x[32], pub_y[32], pub65[65];
    uint8_t priv2[32], pub2_64[64], pub1_64[64], shared1[32], shared2[32];
    uint8_t pt[32], ct[32], rt[32], hmac_out[32];
    uint8_t digest[32], sig[MBEDTLS_ECDSA_MAX_LEN];
    uint32_t sig_len = 0u;
    int rc = -1;

    if (!s_crypto_ready) {
        return -1;
    }
    if (bky_hal_sha256(msg, sizeof(msg) - 1u, digest) != 0u) {
        goto cleanup;
    }
    if (bky_hal_p256_keygen(priv, pub_x, pub_y) != 0u) {
        goto cleanup;
    }
    if (bky_hal_p256_sign_digest(priv, digest, sig, sizeof(sig), &sig_len) != 0u) {
        goto cleanup;
    }

    pub65[0] = 0x04u;
    memcpy(pub65 + 1u, pub_x, 32u);
    memcpy(pub65 + 33u, pub_y, 32u);

    mbedtls_ecdsa_context vctx;
    mbedtls_ecdsa_init(&vctx);
    int vret = mbedtls_ecp_group_load(&vctx.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP256R1);
    if (vret == 0) {
        vret = mbedtls_ecp_point_read_binary(&vctx.MBEDTLS_PRIVATE(grp),
                                             &vctx.MBEDTLS_PRIVATE(Q),
                                             pub65,
                                             sizeof(pub65));
    }
    if (vret == 0) {
        vret = mbedtls_ecdsa_read_signature(&vctx, digest, 32u, sig, sig_len);
    }
    mbedtls_ecdsa_free(&vctx);
    if (vret != 0) {
        rc = -2;
        goto cleanup;
    }

    /* ECDH symmetry check */
    if (bky_hal_p256_keygen(priv2, pub2_64, pub2_64 + 32u) != 0u) {
        rc = -3;
        goto cleanup;
    }
    memcpy(pub1_64, pub_x, 32u);
    memcpy(pub1_64 + 32u, pub_y, 32u);
    if (bky_hal_p256_ecdh(priv, pub2_64, shared1) != 0u ||
        bky_hal_p256_ecdh(priv2, pub1_64, shared2) != 0u ||
        memcmp(shared1, shared2, 32u) != 0) {
        rc = -4;
        goto cleanup;
    }

    /* AES-256-CBC round-trip check */
    memcpy(pt, digest, 32u);
    if (bky_hal_aes256_cbc(shared1, 1u, pt, sizeof(pt), ct) != 0u ||
        bky_hal_aes256_cbc(shared1, 0u, ct, sizeof(ct), rt) != 0u ||
        memcmp(pt, rt, sizeof(pt)) != 0) {
        rc = -5;
        goto cleanup;
    }

    /* RFC 4231 Test Case 1 HMAC-SHA-256 known-answer test */
    static const uint8_t rfc_key[20] = {
        0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu,
        0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu, 0x0bu,
    };
    static const uint8_t rfc_data[8] = "Hi There";
    static const uint8_t rfc_exp[32] = {
        0xb0u, 0x34u, 0x4cu, 0x61u, 0xd8u, 0xdbu, 0x38u, 0x53u,
        0x5cu, 0xa8u, 0xafu, 0xceu, 0xafu, 0x0bu, 0xf1u, 0x2bu,
        0x88u, 0x1du, 0xc2u, 0x00u, 0xc9u, 0x83u, 0x3du, 0xa7u,
        0x26u, 0xe9u, 0x37u, 0x6cu, 0x2eu, 0x32u, 0xcfu, 0xf7u,
    };
    if (bky_hal_hmac_sha256(rfc_key, sizeof(rfc_key), rfc_data, sizeof(rfc_data), hmac_out) != 0u ||
        memcmp(hmac_out, rfc_exp, sizeof(rfc_exp)) != 0) {
        rc = -6;
        goto cleanup;
    }

    rc = 0;

cleanup:
    mbedtls_platform_zeroize(priv, sizeof(priv));
    mbedtls_platform_zeroize(priv2, sizeof(priv2));
    mbedtls_platform_zeroize(shared1, sizeof(shared1));
    mbedtls_platform_zeroize(shared2, sizeof(shared2));
    mbedtls_platform_zeroize(pt, sizeof(pt));
    mbedtls_platform_zeroize(ct, sizeof(ct));
    mbedtls_platform_zeroize(rt, sizeof(rt));
    mbedtls_platform_zeroize(hmac_out, sizeof(hmac_out));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(sig, sizeof(sig));
    return rc;
}
