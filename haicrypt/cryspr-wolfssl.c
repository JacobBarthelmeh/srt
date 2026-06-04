/*
 * SRT - Secure, Reliable, Transport
 * Copyright (c) 2024 Haivision Systems Inc.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 */


/*****************************************************************************
written by
   Haivision Systems Inc.

   2024 wolfSSL CRYSPR/4SRT (CRYypto Service PRovider for SRT)
*****************************************************************************/

#include "hcrypt.h"

#include <string.h>

#include <wolfssl/wolfcrypt/hmac.h>     /* WC_SHA hash type for wc_PBKDF2 */

/* AES GCM uses a 96-bit (12-byte) nonce in HaiCrypt (see hcrypt_SetGcmIV). */
#define CRYSPR_WOLFSSL_GCM_IV_SZ  12

/* Single shared PRNG, initialized in crysprWolfSSL(). */
static WC_RNG crysprWolfSSL_rng;

typedef struct tag_crysprWolfSSL_AES_cb {
        CRYSPR_cb       ccb;            /* CRYSPR control block */
        /* Add other cryptolib specific data here */
#ifdef CRYSPR2
        CRYSPR_AESCTX   aes_kek_buf;        /* Key Encrypting Key (KEK) */
        CRYSPR_AESCTX   aes_sek_buf[2];     /* even/odd Stream Encrypting Key (SEK) */
#endif
} crysprWolfSSL_cb;


int crysprWolfSSL_Prng(unsigned char *rn, int len)
{
    return (wc_RNG_GenerateBlock(&crysprWolfSSL_rng, rn, (word32)len) == 0 ? 0 : -1);
}

int crysprWolfSSL_AES_SetKey(
        int cipher_type,            /* One of HCRYPT_CTX_MODE_[CLRTXT|AESECB|AESCTR|AESGCM] */
        bool bEncrypt,              /* true:encrypt key, false:decrypt key*/
        const unsigned char *kstr,  /* key string */
        size_t kstr_len,            /* kstr length in  bytes (16, 24, or 32 bytes, for AES128,AES192, or AES256) */
        CRYSPR_AESCTX *aes_key)     /* Cryptolib Specific AES key context */
{
    if (cipher_type == HCRYPT_CTX_MODE_CLRTXT) {
        return 0;
    }

    if (!(kstr_len == 16 || kstr_len == 24 || kstr_len == 32)) {
        HCRYPT_LOG(LOG_ERR, "%s", "wc_AesSetKey invalid key length\n");
        return -1;
    }

    int ret;
    if (cipher_type == HCRYPT_CTX_MODE_AESGCM) {
        /* GCM uses the same key schedule for encryption and decryption. */
        ret = wc_AesGcmSetKey(aes_key, kstr, (word32)kstr_len);
    } else {
        /* ECB (used by the fallback AES key wrap) honours the direction;
           CTR always decrypts using the encryption schedule. */
        int dir = (cipher_type == HCRYPT_CTX_MODE_AESCTR || bEncrypt)
                ? AES_ENCRYPTION : AES_DECRYPTION;
        ret = wc_AesSetKey(aes_key, kstr, (word32)kstr_len, NULL, dir);
    }

    return ret == 0 ? 0 : -1;
}

int crysprWolfSSL_AES_EcbCipher( /* AES Electronic Codebook cipher*/
    bool bEncrypt,              /* true:encrypt, false:decrypt */
    CRYSPR_AESCTX *aes_key,     /* CryptoLib AES context */
    const unsigned char *indata,/* src (clear text)*/
    size_t inlen,               /* length */
    unsigned char *out_txt,     /* dst (cipher text) */
    size_t *outlen)             /* dst len */
{
    int nblk = (int)(inlen/CRYSPR_AESBLKSZ);
    int nmore = (int)(inlen%CRYSPR_AESBLKSZ);

    if (bEncrypt) {
        /* Encrypt complete blocks in one shot */
        if (nblk > 0) {
            if (wc_AesEcbEncrypt(aes_key, out_txt, indata, (word32)(nblk*CRYSPR_AESBLKSZ)) != 0)
                return -1;
        }
        /* Encrypt last incomplete block with zero padding */
        if (0 < nmore) {
            unsigned char intxt[CRYSPR_AESBLKSZ];

            memcpy(intxt, &indata[(nblk*CRYSPR_AESBLKSZ)], nmore);
            memset(intxt+nmore, 0, CRYSPR_AESBLKSZ-nmore);
            if (wc_AesEcbEncrypt(aes_key, &out_txt[(nblk*CRYSPR_AESBLKSZ)], intxt, CRYSPR_AESBLKSZ) != 0)
                return -1;
            nblk++;
        }
        if (outlen != NULL) *outlen = nblk*CRYSPR_AESBLKSZ;
    } else { /* Decrypt */
        if (nblk > 0) {
            if (wc_AesEcbDecrypt(aes_key, out_txt, indata, (word32)(nblk*CRYSPR_AESBLKSZ)) != 0)
                return -1;
        }
        /* No incomplete block expected on decrypt */
        if (outlen != NULL) *outlen = nblk*CRYSPR_AESBLKSZ;
    }
    return 0;
}

int crysprWolfSSL_AES_CtrCipher( /* AES-CTR128 Encryption */
    bool bEncrypt,              /* true:encrypt, false:decrypt */
    CRYSPR_AESCTX *aes_key,     /* CryptoLib AES context */
    unsigned char *iv,          /* iv */
    const unsigned char *indata,/* src */
    size_t inlen,               /* src length */
    unsigned char *out_txt)     /* dest buffer[inlen] */
{
    (void)bEncrypt;             /* CTR mode encrypt for both encryption and decryption */

    /* Each SRT packet is encrypted with a fresh IV, so reset the cached
       keystream position before loading the new counter block. */
    aes_key->left = 0;
    if (wc_AesSetIV(aes_key, iv) != 0)
        return -1;
    if (wc_AesCtrEncrypt(aes_key, out_txt, indata, (word32)inlen) != 0)
        return -1;

    return 0;
}

int crysprWolfSSL_AES_GCMCipher( /* AES-GCM Encryption */
    bool bEncrypt,                  /* true:encrypt, false:decrypt */
    CRYSPR_AESCTX *aes_key,         /* CryptoLib AES context */
    unsigned char *iv,              /* iv */
    const unsigned char *aad,       /* associated data */
    size_t aadlen,
    const unsigned char *indata,    /* src */
    size_t inlen,                   /* src length */
    unsigned char *out_txt,         /* dest */
    unsigned char *out_tag)         /* auth tag */
{
    if (bEncrypt) {
        if (wc_AesGcmEncrypt(aes_key, out_txt, indata, (word32)inlen,
                    iv, CRYSPR_WOLFSSL_GCM_IV_SZ,
                    out_tag, HAICRYPT_AUTHTAG_MAX,
                    aad, (word32)aadlen) != 0)
            return -1;
    } else {
        if (wc_AesGcmDecrypt(aes_key, out_txt, indata, (word32)inlen,
                    iv, CRYSPR_WOLFSSL_GCM_IV_SZ,
                    out_tag, HAICRYPT_AUTHTAG_MAX,
                    aad, (word32)aadlen) != 0)
            return -1;
    }

    return 0;
}

#ifdef CRYSPR2
static CRYSPR_cb *crysprWolfSSL_Open(CRYSPR_methods *cryspr, size_t max_len)
{
    crysprWolfSSL_cb *aes_data;

    aes_data = (crysprWolfSSL_cb *)crysprHelper_Open(cryspr, sizeof(crysprWolfSSL_cb), max_len);
    if (NULL == aes_data) {
        HCRYPT_LOG(LOG_ERR, "crysprHelper_Open(%p, %zd, %zd) failed\n", cryspr, sizeof(crysprWolfSSL_cb), max_len);
        return(NULL);
    }

    aes_data->ccb.aes_kek = &aes_data->aes_kek_buf; //key encrypting key
    aes_data->ccb.aes_sek[0] = &aes_data->aes_sek_buf[0]; //stream encrypting key
    aes_data->ccb.aes_sek[1] = &aes_data->aes_sek_buf[1]; //stream encrypting key

    return(&aes_data->ccb);
}

static int crysprWolfSSL_Close(CRYSPR_cb *cryspr_cb)
{
    return(crysprHelper_Close(cryspr_cb));
}
#endif /* CRYSPR2 */

/*
* Password-based Key Derivation Function
*/
int crysprWolfSSL_KmPbkdf2(
    CRYSPR_cb *cryspr_cb,
    char *passwd,           /* passphrase */
    size_t passwd_len,      /* passphrase len */
    unsigned char *salt,    /* salt */
    size_t salt_len,        /* salt_len */
    int itr,                /* iterations */
    size_t key_len,         /* key_len */
    unsigned char *out)     /* derived key buffer[key_len]*/
{
    (void)cryspr_cb;

    int ret = wc_PBKDF2(out, (const byte *)passwd, (int)passwd_len,
            salt, (int)salt_len, itr, (int)key_len, WC_SHA);

    return ret == 0 ? 0 : -1;
}

static CRYSPR_methods crysprWolfSSL_methods;

CRYSPR_methods *crysprWolfSSL(void)
{
    if (crysprWolfSSL_methods.open)
        return(&crysprWolfSSL_methods);

    crysprInit(&crysprWolfSSL_methods); /* Set default methods */

    /* CryptoLib Primitive API */
    crysprWolfSSL_methods.prng           = crysprWolfSSL_Prng;
    crysprWolfSSL_methods.aes_set_key    = crysprWolfSSL_AES_SetKey;
#if CRYSPR_HAS_AESCTR
    crysprWolfSSL_methods.aes_ctr_cipher = crysprWolfSSL_AES_CtrCipher;
#endif
#if CRYSPR_HAS_AESGCM
    crysprWolfSSL_methods.aes_gcm_cipher = crysprWolfSSL_AES_GCMCipher;
#endif
#if !(CRYSPR_HAS_AESCTR && CRYSPR_HAS_AESKWRAP)
    /* AES-ECB only required if cryspr has no AES-CTR or no AES KeyWrap */
    crysprWolfSSL_methods.aes_ecb_cipher = crysprWolfSSL_AES_EcbCipher;
#endif

    //--Crypto Session (Top API)
#ifdef CRYSPR2
    crysprWolfSSL_methods.open     = crysprWolfSSL_Open;
    crysprWolfSSL_methods.close    = crysprWolfSSL_Close;
#endif
    //--Keying material (km) encryption
    crysprWolfSSL_methods.km_pbkdf2  = crysprWolfSSL_KmPbkdf2;

    // Initialize the shared PRNG
    if (wc_InitRng(&crysprWolfSSL_rng) != 0)
    {
        HCRYPT_LOG(LOG_CRIT, "%s", "crysprWolfSSL: STATIC INIT FAILED on wc_InitRng\n");
        return NULL;
    }

    return(&crysprWolfSSL_methods);
}
