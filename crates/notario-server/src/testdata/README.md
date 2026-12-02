# Test fixtures

`oidc_test_rs256.pk8`: an RSA-2048 PKCS#8 (DER) key generated with
`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048` and
`openssl pkcs8 -topk8 -nocrypt -outform DER` (ring wants PKCS#8, not PKCS#1). **Test only.** The
`oidc.rs` tests use it to sign id_tokens for a fake provider. It protects nothing and is
trusted nowhere.
