# certvalidated: when a certificate signature becomes an identity card

*DownUnderCTF 2025 · crypto · 2 solves*

`certvalidated` presents itself as a CMS-signing problem. The service gives us a message, asks for a base64 CMS blob, and prints the flag only when the content hash, CMS signature, and certificate chain all validate.

That sounds like a request to break public-key cryptography. It is not. The RSA signature is fine. The bug is subtler and much more dangerous: the certificate-validation library uses the outer signature bytes of a certificate as the key for its trusted-root cache.

> **Idea:** make a certificate with a key I control, copy only the trusted root's outer ASN.1 signature value into it, then use my real private key to sign the CMS message. The vulnerable validator mistakes my certificate for its trust anchor.

## Three checks, one weak link

The challenge checker is refreshingly direct:

```python
hashok, signatureok, certok = plain.verify(content_info, TO_SIGN.encode(), [DUCTF_ROOT_CA])

if all([hashok, signatureok, certok]):
    print(open('flag.txt').read())
```

So the forged `SignedData` needs to satisfy three independent conditions:

| Check | What it means | How the payload satisfies it |
| --- | --- | --- |
| `hashok` | The encapsulated content is the prompted string. | Embed that exact byte string. |
| `signatureok` | The CMS signer really signed the content. | Sign it with an attacker-generated RSA private key. |
| `certok` | The signer is trusted. | Exploit the trust-root lookup in `certvalidator`. |

The first two are normal CMS work. The last one is where the library loses track of what a certificate *is*.

## The cache key that should never have existed

The Dockerfile pins `endesive==2.18.5`; its resolved dependency set uses `certvalidator 0.11.1`. In that version, `CertificateRegistry` indexes roots by `Certificate.signature`:

```python
for trust_root in trust_roots:
    self._ca_lookup[trust_root.signature] = True

def is_ca(self, cert):
    return self._ca_lookup.get(cert.signature, False)
```

`Certificate.signature` is the outer `signatureValue` BIT STRING—the signature *on* the certificate—not a hash of the certificate, its subject, or its public key. Two arbitrary certificate objects with the same bytes in that field hit the same cache entry.

That distinction matters because there are two signatures in this attack:

```text
certificate.signature_value   copied from root.crt
CMS SignerInfo.signature      created with the attacker's RSA key
```

Copying the first one does not make the generated certificate genuinely root-signed. Its `tbsCertificate` contains my public key and a new serial number, so conventional PKI validation would reject it. The affected cache, however, treats matching signature bytes as proof that it is a CA and short-circuits the trust decision.

## Building the accepted CMS object

The solver follows a deliberately narrow path:

1. Generate a new 2048-bit RSA key and a syntactically valid certificate for it. The issuer name matches the supplied root's subject so CMS issuer-and-serial lookup is uncomplicated.
2. Parse the generated certificate and the real root with `asn1crypto`.
3. Replace only the generated certificate's `signature_value` with the root's value.
4. Sign the exact challenge message with the generated private key using PKCS#1 v1.5/SHA-256.
5. Put the mutated certificate and the fresh message signature into CMS `SignedData`.

The mutation is just this:

```python
attacker_asn1 = asn1_x509.Certificate.load(attacker_der)
root_asn1 = asn1_x509.Certificate.load(root_der)
attacker_asn1["signature_value"] = root_asn1["signature_value"]
```

And the CMS signature is independently genuine:

```python
message_signature = key.sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256())
```

This is why the exploit is a validation failure, not a cryptographic forgery. The service validates a valid CMS signature made by an attacker key, then grants that key trust because of an unrelated, copied byte string.

The full CMS construction is in [`solve.py`](solve.py). Keeping it explicit makes it easy to inspect which bytes are borrowed from the root and which are produced by the attacker.

## Local reproduction

Build the supplied service and run it in one terminal:

```sh
docker build -f Dockerfile.handout -t ductf2025-certvalidated-local .
docker run --rm -p 31338:1337 ductf2025-certvalidated-local
```

Then, from this directory:

```sh
python3 -m pip install cryptography asn1crypto
python3 solve.py 127.0.0.1 31338
```

The solver's successful local run returned all three booleans before printing the supplied flag:

![Local solver output: each verifier result is true.](images/local-solver-run.png)

## Takeaway and source

Certificate validation has to bind trust to the certificate object and its key material, not to a value that happens to be attached to it. A cryptographic signature is evidence only when it is verified over the right bytes and tied to the right identity.

The handout files in this directory come from the official [DownUnderCTF 2025 `certvalidated` source](https://github.com/DownUnderCTF/Challenges_2025_Public/tree/main/crypto/certvalidated). The public challenge configuration records the static event flag and two solves; this article validates the exploit only against the supplied local service.
