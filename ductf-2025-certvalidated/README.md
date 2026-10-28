# certvalidated: when a certificate signature becomes an identity card

*DownUnderCTF 2025 · crypto · 2 solves*

The service gives us a fixed message and asks for a base64-encoded CMS object. CMS, short for Cryptographic Message Syntax, packages a message with a signature and the signer's certificate. The handout includes the checker and `root.crt`, the certificate it trusts. To get the flag, we need all three verification results to be true.

We can generate a key and sign the message ourselves, but our certificate should not be trusted. The opening is in how the certificate-validation library recognizes a trusted root: it compares the signature bytes attached to the certificate. Those bytes are public, and the solver copies them from `root.crt` onto a certificate containing its own public key.

> **Idea:** sign the message with a key I control, then make the validator mistake my certificate for a trust anchor—the certificate where it can stop checking the chain.

## Three checks, one weak link

The checker passes the expected message and the trusted certificate to `plain.verify`:

```python
hashok, signatureok, certok = plain.verify(content_info, TO_SIGN.encode(), [DUCTF_ROOT_CA])

if all([hashok, signatureok, certok]):
    print(open('flag.txt').read())
```

The returned booleans describe three checks. The exact `hashok` behavior matters here because the solver omits CMS signed attributes, the optional metadata that can carry a separate message digest:

| Check | What it means | How the payload satisfies it |
| --- | --- | --- |
| `hashok` | Compare the message digest with the signed digest, when signed attributes exist. | With no signed attributes, this verifier compares the message digest with itself and returns true. |
| `signatureok` | The signature verifies over the message passed to the checker. | Sign that exact message with an attacker-generated RSA private key. |
| `certok` | The signer is trusted. | Exploit the trust-root lookup in `certvalidator`. |

The solver also embeds the same message in `SignedData`, but this version of the verifier uses the checker's `TO_SIGN` bytes for signature verification. Embedding content alone does not satisfy that check. We still need a valid signature over the expected message; the trust decision is the part we bypass.

## The cache key that should never have existed

The Dockerfile pins `endesive==2.18.5`, whose package metadata lists `certvalidator` without a version pin. The original analysis identifies `certvalidator 0.11.1`; its source contains the lookup below. A fresh dependency resolution is not a record of the original installed environment. In this version, `CertificateRegistry` indexes roots by `Certificate.signature` (unrelated setup omitted):

```python
for trust_root in trust_roots:
    self._ca_lookup[trust_root.signature] = True

def is_ca(self, cert):
    return self._ca_lookup.get(cert.signature, False)
```

`Certificate.signature` exposes the certificate's outer `signatureValue` field. ASN.1, the structured format used for certificates, stores it as a BIT STRING. This is the signature *on* the certificate. It is not a fingerprint of the whole certificate. Two certificates with the same bytes in this field hit the same cache entry, even if their public keys differ. The lookup is visible in the [0.11.1 registry source](https://github.com/wbond/certvalidator/blob/0.11.1/certvalidator/registry.py).

That distinction matters because there are two signatures in this attack:

```text
certificate.signature_value   copied from root.crt
CMS SignerInfo.signature      created with the attacker's RSA key
```

Copying the first signature does not make the generated certificate root-signed. `tbsCertificate` is the certificate body covered by that signature. Ours contains a different public key and serial number, so the copied signature would fail if checked against that body.

The path builder stops before doing that check. Its `_walk_issuers` method accepts a path as soon as the first certificate's signature appears in `_ca_lookup`. Our certificate therefore becomes a one-certificate path with itself as the trust anchor. The validator treats the anchor as already trusted instead of checking whether the real root signed our certificate.

## Building the accepted CMS object

The solver builds the payload in five steps:

1. Generate a new 2048-bit RSA key and a certificate containing its public key. The solver copies the root's subject into the issuer field and enables `digital_signature` key usage, which the checker requires. Matching the issuer name does not make the certificate trusted.
2. Parse the generated certificate and the real root with `asn1crypto`.
3. Replace only the generated certificate's `signature_value` with the root's value.
4. Sign the exact challenge message with the generated private key using the PKCS#1 v1.5 RSA signature scheme and SHA-256.
5. Put the mutated certificate and the fresh message signature into CMS `SignedData`.

After converting both certificates to DER, their binary encoding, the mutation is just this (the encoding calls are shortened here):

```python
attacker_asn1 = asn1_x509.Certificate.load(attacker_der)
root_asn1 = asn1_x509.Certificate.load(root_der)
attacker_asn1["signature_value"] = root_asn1["signature_value"]
```

And the CMS signature is independently genuine:

```python
message_signature = key.sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256())
```

The CMS `SignerInfo` identifies our certificate by issuer and serial number; the solver takes both from the mutated certificate. The verifier can then use our public key to verify the message signature. The signature is valid, but the key receives trust through the copied certificate-signature bytes.

The full CMS construction is in [`solve.py`](solve.py). Keeping it explicit makes it easy to inspect which bytes are borrowed from the root and which are produced by the attacker.

## Local reproduction

From this directory, build the supplied service and run it in one terminal:

```sh
docker build -f Dockerfile.handout -t ductf2025-certvalidated-local .
docker run --rm -p 31338:1337 ductf2025-certvalidated-local
```

Then, from this directory:

```sh
python3 -m pip install cryptography asn1crypto
python3 solve.py 127.0.0.1 31338
```

The solver's `MESSAGE` matches the fixed `TO_SIGN` in the supplied checker; it does not extract a new message from the banner. The included capture shows `hashok`, `signatureok`, and `certok` all true, followed by the supplied flag. Those four outputs are the success check:

![Local solver output: each verifier result is true.](images/local-solver-run.png)

## Source

The handout files in this directory come from the official [DownUnderCTF 2025 `certvalidated` source](https://github.com/DownUnderCTF/Challenges_2025_Public/tree/main/crypto/certvalidated). The public challenge configuration records the static event flag and two solves; this article validates the exploit only against the supplied local service.
