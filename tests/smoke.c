/* C11 smoke test for packaged anomalyco/awslc (AWS-LC + Argon2) static libraries. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/curve25519.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <argon2.h>

#ifndef BORINGSSL_PREFIX
#error "BORINGSSL_PREFIX is not defined; packaged headers are not prefixed"
#endif

#ifndef ANOMALY_ARGON2_PREFIX
#error "ANOMALY_ARGON2_PREFIX is not defined; packaged argon2.h is not prefixed"
#endif

static void fail(const char *msg) {
  fprintf(stderr, "smoke test FAILED: %s\n", msg);
  exit(1);
}

static void test_sha256(void) {
  static const uint8_t expected[SHA256_DIGEST_LENGTH] = {
      0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
      0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
      0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
      0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
  };
  uint8_t digest[SHA256_DIGEST_LENGTH];
  SHA256((const uint8_t *)"abc", 3, digest);
  if (memcmp(digest, expected, sizeof(expected)) != 0) {
    fail("SHA-256 mismatch");
  }
}

static void test_aes_256_gcm(void) {
  uint8_t key[32];
  uint8_t nonce[12];
  for (size_t i = 0; i < sizeof(key); i++) key[i] = (uint8_t)i;
  for (size_t i = 0; i < sizeof(nonce); i++) nonce[i] = (uint8_t)(0xa0 + i);

  const uint8_t pt[] = "anomaly-awslc aes-256-gcm smoke test";
  const uint8_t aad[] = "aad";
  uint8_t ct[sizeof(pt) + EVP_AEAD_MAX_OVERHEAD];
  uint8_t out[sizeof(pt)];
  size_t ct_len = 0;
  size_t out_len = 0;

  EVP_AEAD_CTX ctx;
  EVP_AEAD_CTX_zero(&ctx);
  if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, sizeof(key),
                         EVP_AEAD_DEFAULT_TAG_LENGTH, NULL)) {
    fail("EVP_AEAD_CTX_init");
  }
  if (!EVP_AEAD_CTX_seal(&ctx, ct, &ct_len, sizeof(ct), nonce, sizeof(nonce),
                         pt, sizeof(pt), aad, sizeof(aad))) {
    fail("EVP_AEAD_CTX_seal");
  }
  if (!EVP_AEAD_CTX_open(&ctx, out, &out_len, sizeof(out), nonce, sizeof(nonce),
                         ct, ct_len, aad, sizeof(aad))) {
    fail("EVP_AEAD_CTX_open");
  }
  if (out_len != sizeof(pt) || memcmp(out, pt, sizeof(pt)) != 0) {
    fail("AES-256-GCM roundtrip mismatch");
  }
  ct[0] ^= 0x01;
  if (EVP_AEAD_CTX_open(&ctx, out, &out_len, sizeof(out), nonce, sizeof(nonce),
                        ct, ct_len, aad, sizeof(aad))) {
    fail("AES-256-GCM accepted tampered ciphertext");
  }
  EVP_AEAD_CTX_cleanup(&ctx);
}

static void test_ed25519(void) {
  uint8_t pub[ED25519_PUBLIC_KEY_LEN];
  uint8_t priv[ED25519_PRIVATE_KEY_LEN];
  uint8_t sig[ED25519_SIGNATURE_LEN];
  const uint8_t msg[] = "anomaly-awslc ed25519";

  ED25519_keypair(pub, priv);
  if (!ED25519_sign(sig, msg, sizeof(msg), priv)) {
    fail("ED25519_sign");
  }
  if (!ED25519_verify(msg, sizeof(msg), sig, pub)) {
    fail("ED25519_verify");
  }
  sig[0] ^= 0x80;
  if (ED25519_verify(msg, sizeof(msg), sig, pub)) {
    fail("ED25519_verify accepted bad signature");
  }
}

static void test_x25519(void) {
  uint8_t pub_a[X25519_PUBLIC_VALUE_LEN], priv_a[X25519_PRIVATE_KEY_LEN];
  uint8_t pub_b[X25519_PUBLIC_VALUE_LEN], priv_b[X25519_PRIVATE_KEY_LEN];
  uint8_t shared_a[X25519_SHARED_KEY_LEN], shared_b[X25519_SHARED_KEY_LEN];

  X25519_keypair(pub_a, priv_a);
  X25519_keypair(pub_b, priv_b);
  if (!X25519(shared_a, priv_a, pub_b) || !X25519(shared_b, priv_b, pub_a)) {
    fail("X25519");
  }
  if (memcmp(shared_a, shared_b, sizeof(shared_a)) != 0) {
    fail("X25519 shared secret mismatch");
  }
}

static int dummy_quic_set_read_secret(SSL *ssl, enum ssl_encryption_level_t level,
                                      const SSL_CIPHER *cipher,
                                      const uint8_t *secret, size_t secret_len) {
  (void)ssl; (void)level; (void)cipher; (void)secret; (void)secret_len;
  return 1;
}

static int dummy_quic_set_write_secret(SSL *ssl, enum ssl_encryption_level_t level,
                                       const SSL_CIPHER *cipher,
                                       const uint8_t *secret, size_t secret_len) {
  (void)ssl; (void)level; (void)cipher; (void)secret; (void)secret_len;
  return 1;
}

static int dummy_quic_add_handshake_data(SSL *ssl, enum ssl_encryption_level_t level,
                                         const uint8_t *data, size_t len) {
  (void)ssl; (void)level; (void)data; (void)len;
  return 1;
}

static int dummy_quic_flush_flight(SSL *ssl) {
  (void)ssl;
  return 1;
}

static int dummy_quic_send_alert(SSL *ssl, enum ssl_encryption_level_t level,
                                 uint8_t alert) {
  (void)ssl; (void)level; (void)alert;
  return 1;
}

static void test_tls_dtls_quic(void) {
  SSL_CTX *tls = SSL_CTX_new(TLS_method());
  if (!tls) fail("SSL_CTX_new(TLS_method())");
  if (!SSL_CTX_set_min_proto_version(tls, TLS1_2_VERSION) ||
      !SSL_CTX_set_max_proto_version(tls, TLS1_3_VERSION)) {
    fail("TLS 1.2/1.3 version bounds");
  }
  if (!SSL_CTX_set_min_proto_version(tls, TLS1_3_VERSION)) {
    fail("TLS 1.3 min version");
  }

  static const SSL_QUIC_METHOD quic_method = {
      dummy_quic_set_read_secret,
      dummy_quic_set_write_secret,
      dummy_quic_add_handshake_data,
      dummy_quic_flush_flight,
      dummy_quic_send_alert,
  };
  SSL *ssl = SSL_new(tls);
  if (!ssl) fail("SSL_new");
  if (!SSL_set_quic_method(ssl, &quic_method)) {
    fail("SSL_set_quic_method");
  }
  SSL_free(ssl);
  SSL_CTX_free(tls);

  SSL_CTX *dtls = SSL_CTX_new(DTLS_method());
  if (!dtls) fail("SSL_CTX_new(DTLS_method())");
  if (!SSL_CTX_set_min_proto_version(dtls, DTLS1_2_VERSION) ||
      !SSL_CTX_set_max_proto_version(dtls, DTLS1_2_VERSION)) {
    fail("DTLS 1.2 version bounds");
  }
  SSL_CTX_free(dtls);
}

static void test_argon2id(void) {
  const char *pwd = "password";
  const char *salt = "somesalt";
  uint8_t raw[32];
  char encoded[128];

  int rc = argon2id_hash_raw(2, 1 << 10, 1, pwd, strlen(pwd), salt,
                             strlen(salt), raw, sizeof(raw));
  if (rc != ARGON2_OK) fail(argon2_error_message(rc));

  rc = argon2id_hash_encoded(2, 1 << 10, 1, pwd, strlen(pwd), salt,
                             strlen(salt), 32, encoded, sizeof(encoded));
  if (rc != ARGON2_OK) fail(argon2_error_message(rc));

  if (argon2id_verify(encoded, pwd, strlen(pwd)) != ARGON2_OK) {
    fail("argon2id_verify failed for valid password");
  }
  if (argon2id_verify(encoded, "wrong", 5) == ARGON2_OK) {
    fail("argon2id_verify accepted wrong password");
  }
}

int main(void) {
  test_sha256();
  test_aes_256_gcm();
  test_ed25519();
  test_x25519();
  test_tls_dtls_quic();
  test_argon2id();
  printf("smoke test OK (sha256, aes-256-gcm, ed25519, x25519, tls1.2/1.3, dtls1.2, quic-tls, argon2id)\n");
  return 0;
}
