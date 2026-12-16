> [!WARNING]
> **This page was written by AI.** Claude Code (Claude Opus 5.5) ran the experiments, wrote the probe programs and wrote this report on 2026-12-16, at a maintainer's request. The results come from a single machine and rely on undocumented Apple interfaces. Reproduce them before relying on them.

# ML-DSA in the macOS Security framework: research notes

This page records what the macOS Security framework (the API behind the Keychain) can and cannot do with ML-DSA (FIPS 204) keys as of macOS 27.2. The goal was to find out whether Ghostunnel's macOS keychain backend could sign TLS handshakes with ML-DSA at all. Every result below comes from the probe programs included at the end, which anyone with a Mac can rerun.

## Summary

| Capability | Result |
|---|---|
| ML-DSA in the public SDK headers | ❌ Not there. The constants and functions exist only as private interfaces (SPI) |
| Software key generation, kept in memory only | ✅ Works with `kSecUseDataProtectionKeychain`; ❌ fails without it |
| Signing (`SecKeyCreateSignature` + `kSecKeyAlgorithmMLDSASignatureMessage`) | ✅ Pure ML-DSA, empty context. Go's `crypto/mldsa` accepts the signatures |
| Signing with a context string (`SecKeyCreateMLDSASignature`) | ✅ Go's `crypto/mldsa` accepts the signatures when given the same context |
| Verification (`SecKeyVerifySignature`) | ✅ Works |
| Public key format | Raw FIPS 204 encoding (1952 bytes for ML-DSA-65), the same bytes Go's `mldsa.NewPublicKey` takes |
| Private key format (`SecKeyCreateWithData` / `SecKeyCopyExternalRepresentation`) | Public key followed by the expanded private key (1952 + 4032 = 5984 bytes for ML-DSA-65). A 32-byte seed is refused, and so is the expanded key alone |
| Private key consistency check on import | ❌ None. Swapping the two halves still "imports", and the resulting key produces invalid signatures |
| `SecCertificateCopyKey` on an ML-DSA certificate | ❌ Returns NULL |
| `SecIdentityCreate` (pairing a certificate with a key) | ❌ Throws `NSInvalidArgumentException` |
| `SecPKCS12Import` of ML-DSA PKCS#12 files | ❌ `errSecDecode` (-26275), both with memory-only import and into a file-based keychain |
| File-based (legacy) keychain | ❌ Takes the CDSA code path, which has no ML-DSA |
| Data-protection keychain, from an unsigned binary | Reading is not blocked (a query returns `errSecItemNotFound`, not `errSecMissingEntitlement`). Writing was not tested |
| Secure Enclave ML-DSA-65 key, not stored in the keychain | ✅ Generation and signing work, and Go's `crypto/mldsa` accepts the signatures. The private key cannot be exported |
| Saving and restoring a Secure Enclave key without the keychain | ✅ The key's `kSecAttrTokenOID` blob (2177 bytes) restores a working key through `SecKeyCreateWithData`. No entitlements needed |

## Background

### What TLS needs from a signer

Go's `crypto/tls` (Go 1.27) negotiates the ML-DSA signature schemes `mldsa44` (0x0904), `mldsa65` (0x0905) and `mldsa87` (0x0906). For these schemes `typeAndHashFromSignatureScheme` returns `directSigning`, which is `crypto.Hash(0)`. The handshake then signs through `crypto.SignMessage`:

```go
// crypto/tls/handshake_server_tls13.go (Go 1.27.5)
signed := signedMessage(serverSignatureContext, hs.transcript)
signOpts := crypto.SignerOpts(sigHash)
// ...
sig, err := crypto.SignMessage(hs.cert.PrivateKey.(crypto.Signer), c.config.rand(), signed, signOpts)
```

```go
// crypto/crypto.go (Go 1.27.5)
func SignMessage(signer Signer, rand io.Reader, msg []byte, opts SignerOpts) (signature []byte, err error) {
	if ms, ok := signer.(MessageSigner); ok {
		return ms.SignMessage(rand, msg, opts)
	}
	if hash := opts.HashFunc(); hash != 0 {
		// ... hash msg ...
	}
	return signer.Sign(rand, msg, opts)
}
```

The peer verifies with `mldsa.Verify(pubKey, signed, sig, nil)`. A `crypto.Signer` backed by the Keychain therefore receives the whole TLS 1.3 signed content, not a digest, with `opts.HashFunc() == 0`. It must produce a pure ML-DSA signature with an empty context. Pre-hashed variants (HashML-DSA) are not used.

### Ghostunnel's macOS keychain backend today

`certstore/certstore_darwin.go` enumerates identities with `SecItemCopyMatching(kSecClassIdentity)` against the default (file-based) keychain search list. It then gets the key with `SecIdentityCopyPrivateKey` and signs digests with `SecKeyCreateSignature`. Its `Sign` method rejects any input whose length is not `opts.HashFunc().Size()`, and `algoForPublicKey` only knows RSA and ECDSA. `certloader/certstore_enabled.go` refuses ML-DSA keychain identities on macOS up front (`keychainSupportsMLDSA` is true only on Windows, where CNG signs ML-DSA).

### Where the ML-DSA interfaces come from

The public SDK headers have no ML-DSA SecKey API. The only ML-DSA references in `Security.framework/Headers` are two deprecated CSSM OIDs for a composite ML-DSA-87/RSA-3072 algorithm in `oidsalg.h`. The framework's text-based stub (`Security.tbd`) does export the symbols, and the stub is what the linker uses:

```sh
SDK=$(xcrun --show-sdk-path)
grep -o -i "_[A-Za-z0-9_]*\(mldsa\|mlkem\|hybridsig\)[A-Za-z0-9_]*" \
    "$SDK/System/Library/Frameworks/Security.framework/Security.tbd" | sort -u
```

ML-DSA related exports in the macOS 27.2 SDK:

```
_SecKeyCreateMLDSASignature
_kSecAttrKeySizeMLDSA65
_kSecAttrKeySizeMLDSA87
_kSecAttrKeyTypeHybridSigLAMPS13MLDSARSA
_kSecAttrKeyTypeMLDSA
_kSecKeyAlgorithmMLDSASignatureMessage
```

There is no `kSecAttrKeySizeMLDSA44`. The same stub also exports ML-KEM and Kyber key types (`kSecAttrKeyTypeMLKEM`, `kSecAttrKeyTypeKyber`, `kSecKeyAlgorithmKEMMLKEM`), hybrid signature types (`kSecAttrKeyTypeHybridSig`, `kSecKeyAlgorithmHybridSigSignatureMessage`), and `kSecKeySignatureParameterContext`.

The declarations are in `SecKeyPriv.h` in Apple's open-source Security project ([apple-oss-distributions/Security](https://github.com/apple-oss-distributions/Security), `keychain/headers/SecKeyPriv.h`, read at commit `db15acbe6a7f` on `main`). There they are marked `SPI_AVAILABLE(macos(16.0), ios(19.0), …)`, which is macOS 26 in today's numbering. Apple's own tests for them are in `keychain/SecurityUnitTests/SecKeyMLDSATests.m`. The probes declare the symbols themselves:

```objc
extern const CFStringRef kSecAttrKeyTypeMLDSA;
extern const CFStringRef kSecAttrKeySizeMLDSA65;
extern const SecKeyAlgorithm kSecKeyAlgorithmMLDSASignatureMessage;
extern const CFStringRef kSecKeySignatureParameterContext;
extern CFDataRef SecKeyCreateMLDSASignature(SecKeyRef key, SecKeyAlgorithm algorithm, CFDataRef dataToSign,
                                            CFDictionaryRef parameters, CFErrorRef *error);
```

At runtime these hold the following values:

| Symbol | Value |
|---|---|
| `kSecAttrKeyTypeMLDSA` | `"111"` |
| `kSecAttrKeySizeMLDSA65` | `"65"` (a CFString used as `kSecAttrKeySizeInBits`, not a bit count) |
| `kSecKeyAlgorithmMLDSASignatureMessage` | `"algid:sign:ML-DSA:message"` |
| `SecKeyGetAlgorithmId()` of an ML-DSA key | `10` (`kSecMLDSAAlgorithmID`) |

## Environment

| | |
|---|---|
| Hardware | Mac16,8 (Apple M4 Pro, with a Secure Enclave) |
| OS | macOS 27.2.1 (26B131) |
| SDK | MacOSX 27.2 (Command Line Tools) |
| Compiler | Apple clang 21.0.0 (clang-2100.4.1.1) |
| Go | go1.27.5 darwin/arm64 |
| Fixtures | `tests/testdata/mldsa/` in this repository (ML-DSA-65 `pqserver` certificate, its key in seed-only and seed-and-expanded PKCS#8 form, and PKCS#12 files of both) |

## Methodology

- **Probe program.** A single Objective-C program (`mldsa_probe.m`) calls the Security framework directly, through the SPI declarations above. The program is split into tests T1 to T9, and each test exercises one capability.
- **Independent check.** Every signature the probe produces is written to disk and verified separately with Go's `crypto/mldsa` (`verify.go`), against either the public key that Security exported or the public key in the fixture certificate. A signature counts as working only when Go accepts it. This also shows directly whether the output is usable by `crypto/tls`.
- **Key material.** `keymaterial.go` takes the fixture's seed-and-expanded PKCS#8 key apart (`SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }`). It writes the seed, the expanded key, and both orderings of public key plus expanded key, so the probe can try each as an import format.
- **No persistent side effects.** Every key is created as non-permanent. PKCS#12 imports are either memory-only (`kSecImportToMemoryOnly`) or go into a temporary file-based keychain inside the output directory, which `SecKeychainDelete` removes at the end. The one data-protection keychain test (T8) is a read-only query. Nothing is added to the login keychain or the data-protection keychain.
- **Unsigned binaries.** The probe and the Go programs are built locally and run without code signing or entitlements, as a Ghostunnel binary would be.

## Findings

### T1/T2: key generation requires the data-protection keychain code path

`SecKeyCreateRandomKey` with only a key type and size goes to the legacy CDSA implementation and fails:

```objc
NSDictionary *p = @{ (id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeMLDSA,
                     (id)kSecAttrKeySizeInBits: (__bridge id)kSecAttrKeySizeMLDSA65 };
SecKeyCreateRandomKey((__bridge CFDictionaryRef)p, &err);
// Error Domain=NSOSStatusErrorDomain Code=-4 "inconsistent parameters for CDSA key generation"
```

Adding `kSecUseDataProtectionKeychain: @YES` selects the modern SecKey implementation, the same one iOS uses. With it, generation works without any entitlement, because the key is not stored:

```objc
NSDictionary *p = @{ (id)kSecUseDataProtectionKeychain: @YES,
                     (id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeMLDSA,
                     (id)kSecAttrKeySizeInBits: (__bridge id)kSecAttrKeySizeMLDSA65 };
SecKeyRef k = SecKeyCreateRandomKey((__bridge CFDictionaryRef)p, &err);
// algorithmId=10 type=111 size=65 blockSize=4032 canSign=1
```

`SecKeyGetBlockSize` reports 4032, the size of an expanded ML-DSA-65 private key.

### T2: signing produces pure ML-DSA signatures

```objc
CFDataRef sig = SecKeyCreateSignature(k, kSecKeyAlgorithmMLDSASignatureMessage, (__bridge CFDataRef)msg, &err);
// 3309-byte signature
```

The input is the message itself. `kSecKeyAlgorithmMLDSASignatureMessage` takes unhashed input, so no digest is computed. Go's `crypto/mldsa` accepts the 3309-byte result with an empty context:

```go
err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: ""}) // nil
```

This is exactly the input and output that `crypto.SignMessage` produces and `crypto/tls` checks for the `mldsa65` scheme. `SecKeyVerifySignature` on the matching public key also accepts the signature.

`SecKeyCreateMLDSASignature` takes the same arguments plus a parameter dictionary. The only parameter it supports is `kSecKeySignatureParameterContext`, a context string of at most 255 bytes:

```objc
NSDictionary *params = @{ (__bridge id)kSecKeySignatureParameterContext:
                              [@"ghostunnel" dataUsingEncoding:NSUTF8StringEncoding] };
CFDataRef sig = SecKeyCreateMLDSASignature(k, kSecKeyAlgorithmMLDSASignatureMessage,
                                           (__bridge CFDataRef)msg, (__bridge CFDictionaryRef)params, &err);
```

Go accepts the result with `mldsa.Options{Context: "ghostunnel"}`. Passing `NULL` parameters gives an empty context, which is the same as `SecKeyCreateSignature`.

### T2/T3: key encodings

- **Public key.** `SecKeyCopyExternalRepresentation` on the public key returns the raw FIPS 204 encoding (1952 bytes for ML-DSA-65). This is the content of the certificate's `subjectPublicKey` BIT STRING and the input `mldsa.NewPublicKey(mldsa.MLDSA65(), b)` expects.
- **Private key.** `SecKeyCopyExternalRepresentation` on the private key returns 5984 bytes: the 1952-byte public key followed by the 4032-byte expanded private key. `verify.go` confirms that the first 1952 bytes equal the exported public key.

`SecKeyCreateWithData` takes the same layout. Results for the `pqserver` fixture key:

```objc
SecKeyRef k = SecKeyCreateWithData((__bridge CFDataRef)data, (__bridge CFDictionaryRef)@{
    (id)kSecUseDataProtectionKeychain: @YES,
    (id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeMLDSA,
    (id)kSecAttrKeySizeInBits: (__bridge id)kSecAttrKeySizeMLDSA65,
    (id)kSecAttrKeyClass: (id)kSecAttrKeyClassPrivate }, &err);
```

| Input | Size | Result |
|---|---|---|
| Seed | 32 | `errSecParam` (-50), "ML-DSA private key creation from data failed" |
| Expanded private key | 4032 | `errSecParam` (-50) |
| Public key ‖ expanded private key | 5984 | Imported. Go accepts its signatures against the certificate's public key |
| Expanded private key ‖ public key | 5984 | Imported, but Go rejects its signatures as invalid |

Import does not check that the public and private halves belong together. A malformed or mismatched blob is accepted and then produces bad signatures.

Go's `crypto/mldsa` represents private keys only by their 32-byte seed (`mldsa.PrivateKeySize = 32`, and `PrivateKey.Bytes()` returns the seed). It has no way to output the expanded key. A Go program therefore cannot build the import format from a seed-only key (the default encoding of Go, and of keytool 27 and later). It needs an encoding that already contains the expanded key, such as OpenSSL's default `seed-priv` PKCS#8, which is what `keymaterial.go` reads.

### T4/T5: certificates parse, but their ML-DSA public key does not

```objc
SecCertificateRef cert = SecCertificateCreateWithData(NULL, der);  // parsed; subject summary "pqserver"
SecKeyRef pub = SecCertificateCopyKey(cert);                         // NULL
```

The certificate itself parses, but the Security framework cannot extract an ML-DSA public key from its SubjectPublicKeyInfo. As a direct result, `SecIdentityCreate` cannot pair the certificate with a matching, working private key (imported as in T3):

```
SecIdentityCreate raised NSInvalidArgumentException: SecKeyCopyExternalRepresentation called with NULL SecKeyRef
```

`SecIdentityCreate` calls `SecCertificateCopyKey` internally and passes the NULL result on. Called outside `@try` the exception terminates the process. Ghostunnel's darwin backend builds on `SecIdentityRef` (identity queries, `SecIdentityCopyCertificate`, `SecIdentityCopyPrivateKey`), so this is the central limitation.

### T6/T7: PKCS#12 import does not handle ML-DSA

```objc
SecPKCS12Import(p12, (__bridge CFDictionaryRef)@{ (id)kSecImportExportPassphrase: @"changeit",
                                                  (id)kSecImportToMemoryOnly: @YES }, &items);
```

| File | Target | Result |
|---|---|---|
| `pqserver.p12` (seed-only key) | memory only | `errSecDecode` (-26275), 0 items |
| `pqserver-seed-priv.p12` (seed and expanded key) | memory only | `errSecDecode` (-26275), 0 items |
| `pqserver.p12` | temporary file-based keychain | `errSecDecode` (-26275). Afterwards the keychain holds no identity, key or certificate (`errSecItemNotFound`) |

The whole import fails, so even the certificates and the root CA in the file are not imported. `security import` and Keychain Access both use the same importer, so they cannot load ML-DSA identities either.

### T1/T7: the file-based keychain

The legacy file-based keychain (login keychain, `security create-keychain`, `SecKeychainCreate`) is backed by CDSA. CDSA cannot generate ML-DSA keys (T1) and does not import them (T7). Ghostunnel's current identity query only searches these keychains.

### T8: data-protection keychain access from an unsigned binary

```objc
SecItemCopyMatching((__bridge CFDictionaryRef)@{ (id)kSecUseDataProtectionKeychain: @YES,
    (id)kSecClass: (id)kSecClassIdentity, (id)kSecReturnRef: @YES,
    (id)kSecMatchLimit: (id)kSecMatchLimitAll }, &res);
// OSStatus -25300 (errSecItemNotFound)
```

The unsigned probe was not refused with `errSecMissingEntitlement` (-34018). It got an empty result. Writing to the data-protection keychain (`SecItemAdd`) from an unsigned binary was not tested, because that would modify the user's keychain. Neither was whether an identity query returns ML-DSA identities stored there.

### T9: Secure Enclave ML-DSA keys

```objc
NSDictionary *p = @{ (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
                     (id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeMLDSA,
                     (id)kSecAttrKeySizeInBits: (__bridge id)kSecAttrKeySizeMLDSA65,
                     (id)kSecPrivateKeyAttrs: @{ (id)kSecAttrIsPermanent: @NO } };
SecKeyRef k = SecKeyCreateRandomKey((__bridge CFDictionaryRef)p, &err);
// algorithmId=10 type=111 size=65 blockSize=0 token=com.apple.setoken canSign=1
```

- The Secure Enclave generates ML-DSA-65 keys for an unsigned process when the key is not permanent.
- `SecKeyCopyExternalRepresentation` on the private key fails, because the key cannot leave the Secure Enclave. The public key exports in the usual 1952-byte raw form.
- `SecKeyCreateSignature` with `kSecKeyAlgorithmMLDSASignatureMessage` returns 3309-byte signatures, and Go's `crypto/mldsa` accepts them with an empty context. `SecKeyPriv.h` says that for Secure Enclave keys the framework computes the message representative itself using the ExternalMu-ML-DSA construction. The resulting signatures are still ordinary pure ML-DSA signatures.

The key's attributes include `kSecAttrTokenOID` (`toid`), a 2177-byte opaque blob. Passing that blob back recreates a working key handle, with no keychain item and no entitlement:

```objc
NSData *blob = CFBridgingRelease(SecKeyCopyAttributes(k))[(__bridge id)kSecAttrTokenOID];  // 2177 bytes
SecKeyRef r = SecKeyCreateWithData((__bridge CFDataRef)[NSData data], (__bridge CFDictionaryRef)@{
    (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
    (id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeMLDSA,
    (id)kSecAttrKeySizeInBits: (__bridge id)kSecAttrKeySizeMLDSA65,
    (id)kSecAttrKeyClass: (id)kSecAttrKeyClassPrivate,
    (__bridge id)kSecAttrTokenOID: blob }, &err);
```

Go accepts signatures from the restored key against the original public key. The blob is the Secure Enclave's wrapped form of the key, so it can be stored as an ordinary file. It was not tested whether a blob works across reboots or on another Mac. It is expected to be bound to the Secure Enclave that created it.

## Not covered

- Writing ML-DSA keys, certificates or identities to the data-protection keychain, and whether identity queries there return them.
- Secure Enclave keys stored in the keychain (these need keychain entitlements).
- ML-DSA-87 (the probes use ML-DSA-65 only; the SPI exports `kSecAttrKeySizeMLDSA87`).
- Whether a Secure Enclave token blob survives a reboot.
- Behavior on macOS 26.x. The SPI is marked available from macOS 26, but only 27.2.1 was tested.
- Hardware tokens through CryptoTokenKit (`kSecAttrAccessGroupToken`).

## Reproducing

Requirements: macOS 26 or later with the Xcode Command Line Tools, Go 1.27 or later, and a checkout of this repository for the fixtures. T9 needs a Mac with a Secure Enclave (Apple silicon or T2), so virtual machines such as CI runners cannot run it.

Save the four files below in an empty directory and run:

```sh
./run.sh /path/to/ghostunnel
```

<details>
<summary><code>run.sh</code></summary>

```sh
#!/bin/sh
# run.sh <path to ghostunnel checkout>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
fixtures="$1/tests/testdata/mldsa"
out="$here/out"
rm -rf "$out" && mkdir -p "$out"

echo "== key material"
go run "$here/keymaterial.go" "$fixtures" "$out"

echo "== probe"
clang -fobjc-arc -Wall -framework Foundation -framework Security "$here/mldsa_probe.m" -o "$here/mldsa_probe"
"$here/mldsa_probe" "$fixtures" "$out"

echo "== verify with crypto/mldsa"
go run "$here/verify.go" "$fixtures" "$out"
```

</details>

<details>
<summary><code>keymaterial.go</code>: extracts raw key material from the fixture</summary>

```go
// keymaterial.go: writes the raw ML-DSA-65 key material of the pqserver
// fixture in the layouts the probe tries to import.
//
// Run: go run keymaterial.go <fixture dir> <out dir>
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

// PKCS#8 OneAsymmetricKey, reduced to what is needed here.
type pkcs8 struct {
	Version    int
	Algorithm  asn1.RawValue
	PrivateKey []byte
}

// ML-DSA-PrivateKey, "both" choice (draft-ietf-lamps-dilithium-certificates):
// SEQUENCE { seed OCTET STRING (32), expandedKey OCTET STRING }.
type seedAndExpanded struct {
	Seed     []byte
	Expanded []byte
}

func main() {
	fixtures, out := os.Args[1], os.Args[2]

	keyPEM, err := os.ReadFile(filepath.Join(fixtures, "pqserver-seed-priv.key"))
	check(err)
	block, _ := pem.Decode(keyPEM)
	var p pkcs8
	_, err = asn1.Unmarshal(block.Bytes, &p)
	check(err)
	var k seedAndExpanded
	_, err = asn1.Unmarshal(p.PrivateKey, &k)
	check(err)

	certPEM, err := os.ReadFile(filepath.Join(fixtures, "pqserver.crt"))
	check(err)
	block, _ = pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	check(err)
	pub := cert.PublicKey.(*mldsa.PublicKey).Bytes()

	write := func(name string, parts ...[]byte) {
		var b []byte
		for _, part := range parts {
			b = append(b, part...)
		}
		check(os.WriteFile(filepath.Join(out, name), b, 0o600))
		fmt.Printf("%-24s %5d bytes\n", name, len(b))
	}
	write("fx-seed.bin", k.Seed)
	write("fx-expanded.bin", k.Expanded)
	write("fx-pub-expanded.bin", pub, k.Expanded)
	write("fx-expanded-pub.bin", k.Expanded, pub)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
```

</details>

<details>
<summary><code>mldsa_probe.m</code>: the probe (T1–T9)</summary>

```objc
// mldsa_probe.m: what does the macOS Security framework do with ML-DSA?
//
// Build: clang -fobjc-arc -framework Foundation -framework Security mldsa_probe.m -o mldsa_probe
// Run:   ./mldsa_probe <fixture dir> <out dir>
//
// Writes nothing to the login keychain or the data-protection keychain: keys
// are non-permanent, PKCS#12 imports are memory-only or go to a temporary
// keychain file in <out dir> that is deleted at the end.
#import <Foundation/Foundation.h>
#import <Security/Security.h>

// SPI declared in SecKeyPriv.h (apple-oss-distributions/Security) and exported
// from Security.framework, but absent from the public SDK headers.
extern const CFStringRef kSecAttrKeyTypeMLDSA;
extern const CFStringRef kSecAttrKeySizeMLDSA65;
extern const SecKeyAlgorithm kSecKeyAlgorithmMLDSASignatureMessage;
extern const CFStringRef kSecKeySignatureParameterContext;
extern const CFStringRef kSecAttrTokenOID;
extern CFDataRef SecKeyCreateMLDSASignature(SecKeyRef key, SecKeyAlgorithm algorithm, CFDataRef dataToSign,
                                            CFDictionaryRef parameters, CFErrorRef *error);
extern CFIndex SecKeyGetAlgorithmId(SecKeyRef key);
extern SecIdentityRef SecIdentityCreate(CFAllocatorRef allocator, SecCertificateRef certificate, SecKeyRef privateKey);

static NSString *outDir, *fxDir;
static NSData *msg;

static const char *E(CFErrorRef e) { return e ? [(__bridge NSError *)e description].UTF8String : "(no error)"; }
static NSString *O(NSString *f) { return [outDir stringByAppendingPathComponent:f]; }
static NSString *F(NSString *f) { return [fxDir stringByAppendingPathComponent:f]; }

static void describeKey(const char *label, SecKeyRef k) {
    if (!k) { printf("  %s: NULL\n", label); return; }
    NSDictionary *a = CFBridgingRelease(SecKeyCopyAttributes(k));
    printf("  %s: algorithmId=%ld type=%s size=%s blockSize=%zu token=%s canSign=%d\n", label,
           (long)SecKeyGetAlgorithmId(k), [a[(id)kSecAttrKeyType] description].UTF8String,
           [a[(id)kSecAttrKeySizeInBits] description].UTF8String, SecKeyGetBlockSize(k),
           a[(id)kSecAttrTokenID] ? [a[(id)kSecAttrTokenID] description].UTF8String : "none",
           SecKeyIsAlgorithmSupported(k, kSecKeyOperationTypeSign, kSecKeyAlgorithmMLDSASignatureMessage));
}

// Signs msg with SecKeyCreateSignature and writes the signature to <out>/<file>.
static void sign(const char *label, SecKeyRef k, NSString *file) {
    CFErrorRef err = NULL;
    NSData *sig = CFBridgingRelease(SecKeyCreateSignature(k, kSecKeyAlgorithmMLDSASignatureMessage,
                                                          (__bridge CFDataRef)msg, &err));
    if (!sig) { printf("  %s: SecKeyCreateSignature failed: %s\n", label, E(err)); return; }
    printf("  %s: SecKeyCreateSignature -> %lu-byte signature (%s)\n", label, (unsigned long)sig.length, file.UTF8String);
    [sig writeToFile:O(file) atomically:YES];
}

static void writePublicKey(SecKeyRef priv, NSString *file) {
    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    NSData *d = pub ? CFBridgingRelease(SecKeyCopyExternalRepresentation(pub, NULL)) : nil;
    printf("  public key external representation: %lu bytes (%s)\n", (unsigned long)d.length, file.UTF8String);
    [d writeToFile:O(file) atomically:YES];
    if (pub) CFRelease(pub);
}

static NSData *pemToDER(NSString *path) {
    NSString *s = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    NSMutableString *b64 = [NSMutableString string];
    BOOL in = NO;
    for (NSString *line in [s componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"-----BEGIN"]) { in = YES; continue; }
        if ([line hasPrefix:@"-----END"]) break;
        if (in) [b64 appendString:line];
    }
    return [[NSData alloc] initWithBase64EncodedString:b64 options:0];
}

static NSDictionary *mldsa65(NSDictionary *extra) {
    NSMutableDictionary *p = [@{ (id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeMLDSA,
                                 (id)kSecAttrKeySizeInBits: (__bridge id)kSecAttrKeySizeMLDSA65 } mutableCopy];
    [p addEntriesFromDictionary:extra];
    return p;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 3) { fprintf(stderr, "usage: %s <fixture dir> <out dir>\n", argv[0]); return 2; }
        fxDir = @(argv[1]);
        outDir = @(argv[2]);
        msg = [@"ghostunnel ml-dsa probe message" dataUsingEncoding:NSUTF8StringEncoding];
        [msg writeToFile:O(@"msg.bin") atomically:YES];

        printf("%s\n", [NSProcessInfo processInfo].operatingSystemVersionString.UTF8String);
        printf("kSecAttrKeyTypeMLDSA=%s kSecAttrKeySizeMLDSA65=%s kSecKeyAlgorithmMLDSASignatureMessage=%s\n",
               [(__bridge NSString *)kSecAttrKeyTypeMLDSA UTF8String], [(__bridge NSString *)kSecAttrKeySizeMLDSA65 UTF8String],
               [(__bridge NSString *)kSecKeyAlgorithmMLDSASignatureMessage UTF8String]);

        printf("\n[T1] SecKeyCreateRandomKey, ML-DSA-65, without kSecUseDataProtectionKeychain\n");
        {
            CFErrorRef err = NULL;
            SecKeyRef k = SecKeyCreateRandomKey((__bridge CFDictionaryRef)mldsa65(@{}), &err);
            if (k) { describeKey("key", k); CFRelease(k); } else printf("  failed: %s\n", E(err));
        }

        printf("\n[T2] SecKeyCreateRandomKey, ML-DSA-65, kSecUseDataProtectionKeychain=YES (non-permanent)\n");
        {
            CFErrorRef err = NULL;
            SecKeyRef k = SecKeyCreateRandomKey((__bridge CFDictionaryRef)mldsa65(@{ (id)kSecUseDataProtectionKeychain: @YES }), &err);
            if (!k) printf("  failed: %s\n", E(err));
            else {
                describeKey("private key", k);
                NSData *ext = CFBridgingRelease(SecKeyCopyExternalRepresentation(k, NULL));
                printf("  private key external representation: %lu bytes\n", (unsigned long)ext.length);
                [ext writeToFile:O(@"t2-priv-external.bin") atomically:YES];
                writePublicKey(k, @"t2-pub.bin");
                sign("message", k, @"t2-sig.bin");

                // Same key, explicit context string, through the context-capable SPI.
                NSDictionary *params = @{ (__bridge id)kSecKeySignatureParameterContext:
                                              [@"ghostunnel" dataUsingEncoding:NSUTF8StringEncoding] };
                NSData *sig = CFBridgingRelease(SecKeyCreateMLDSASignature(k, kSecKeyAlgorithmMLDSASignatureMessage,
                                                                           (__bridge CFDataRef)msg, (__bridge CFDictionaryRef)params, &err));
                printf("  SecKeyCreateMLDSASignature(context=\"ghostunnel\"): %s\n",
                       sig ? [NSString stringWithFormat:@"%lu-byte signature (t2-ctx-sig.bin)", (unsigned long)sig.length].UTF8String : E(err));
                [sig writeToFile:O(@"t2-ctx-sig.bin") atomically:YES];

                // Verification with the Security framework itself.
                SecKeyRef pub = SecKeyCopyPublicKey(k);
                NSData *own = [NSData dataWithContentsOfFile:O(@"t2-sig.bin")];
                printf("  SecKeyVerifySignature on public key: %d\n",
                       SecKeyVerifySignature(pub, kSecKeyAlgorithmMLDSASignatureMessage, (__bridge CFDataRef)msg, (__bridge CFDataRef)own, NULL));
                CFRelease(pub);
                CFRelease(k);
            }
        }

        printf("\n[T3] SecKeyCreateWithData, private key material of the pqserver fixture\n");
        for (NSString *f in @[ @"fx-seed.bin", @"fx-expanded.bin", @"fx-pub-expanded.bin", @"fx-expanded-pub.bin" ]) {
            NSData *d = [NSData dataWithContentsOfFile:O(f)];
            CFErrorRef err = NULL;
            SecKeyRef k = SecKeyCreateWithData((__bridge CFDataRef)d, (__bridge CFDictionaryRef)mldsa65(@{
                (id)kSecUseDataProtectionKeychain: @YES, (id)kSecAttrKeyClass: (id)kSecAttrKeyClassPrivate }), &err);
            printf("  %s (%lu bytes): %s\n", f.UTF8String, (unsigned long)d.length, k ? "imported" : E(err));
            if (k) {
                sign("  imported key", k, [NSString stringWithFormat:@"t3-%@-sig.bin", f.stringByDeletingPathExtension]);
                CFRelease(k);
            }
        }

        printf("\n[T4] SecCertificateCreateWithData + SecCertificateCopyKey on pqserver.crt\n");
        SecCertificateRef cert = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)pemToDER(F(@"pqserver.crt")));
        {
            printf("  certificate: %s\n", cert ? "parsed" : "NULL");
            NSString *summary = cert ? CFBridgingRelease(SecCertificateCopySubjectSummary(cert)) : nil;
            printf("  subject summary: %s\n", summary.UTF8String ?: "(null)");
            SecKeyRef pub = cert ? SecCertificateCopyKey(cert) : NULL;
            printf("  SecCertificateCopyKey: %s\n", pub ? "key returned" : "NULL");
            if (pub) CFRelease(pub);
        }

        printf("\n[T5] SecIdentityCreate(pqserver.crt, imported pqserver key) in memory\n");
        {
            NSData *d = [NSData dataWithContentsOfFile:O(@"fx-pub-expanded.bin")];
            SecKeyRef k = SecKeyCreateWithData((__bridge CFDataRef)d, (__bridge CFDictionaryRef)mldsa65(@{
                (id)kSecUseDataProtectionKeychain: @YES, (id)kSecAttrKeyClass: (id)kSecAttrKeyClassPrivate }), NULL);
            @try {
                SecIdentityRef ident = SecIdentityCreate(NULL, cert, k);
                printf("  SecIdentityCreate: %s\n", ident ? "identity returned" : "NULL");
                if (ident) CFRelease(ident);
            } @catch (NSException *ex) {
                printf("  SecIdentityCreate raised %s: %s\n", ex.name.UTF8String, ex.reason.UTF8String);
            }
            if (k) CFRelease(k);
        }

        printf("\n[T6] SecPKCS12Import, kSecImportToMemoryOnly=YES\n");
        for (NSString *name in @[ @"pqserver.p12", @"pqserver-seed-priv.p12" ]) {
            CFArrayRef items = NULL;
            OSStatus st = SecPKCS12Import((__bridge CFDataRef)[NSData dataWithContentsOfFile:F(name)],
                                          (__bridge CFDictionaryRef)@{ (id)kSecImportExportPassphrase: @"changeit",
                                                                       (id)kSecImportToMemoryOnly: @YES }, &items);
            printf("  %s: OSStatus %d, %ld items\n", name.UTF8String, (int)st, items ? (long)CFArrayGetCount(items) : 0L);
            if (items) CFRelease(items);
        }

        printf("\n[T7] SecPKCS12Import into a temporary file-based keychain, then identity and key queries\n");
        {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            NSString *path = O(@"probe.keychain-db");
            [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
            SecKeychainRef kc = NULL;
            OSStatus st = SecKeychainCreate(path.fileSystemRepresentation, 4, "test", FALSE, NULL, &kc);
            printf("  SecKeychainCreate: OSStatus %d\n", (int)st);
            if (st == errSecSuccess) {
                CFArrayRef items = NULL;
                st = SecPKCS12Import((__bridge CFDataRef)[NSData dataWithContentsOfFile:F(@"pqserver.p12")],
                                     (__bridge CFDictionaryRef)@{ (id)kSecImportExportPassphrase: @"changeit",
                                                                  (id)kSecImportExportKeychain: (__bridge id)kc }, &items);
                printf("  SecPKCS12Import: OSStatus %d, %ld items\n", (int)st, items ? (long)CFArrayGetCount(items) : 0L);
                if (items) CFRelease(items);
                for (id cls in @[ (id)kSecClassIdentity, (id)kSecClassKey, (id)kSecClassCertificate ]) {
                    CFTypeRef res = NULL;
                    st = SecItemCopyMatching((__bridge CFDictionaryRef)@{ (id)kSecClass: cls, (id)kSecReturnRef: @YES,
                        (id)kSecMatchLimit: (id)kSecMatchLimitAll, (id)kSecMatchSearchList: @[ (__bridge id)kc ] }, &res);
                    printf("  SecItemCopyMatching(%s): OSStatus %d, %ld results\n", [cls UTF8String], (int)st,
                           res ? (long)CFArrayGetCount((CFArrayRef)res) : 0L);
                    if (res) CFRelease(res);
                }
                SecKeychainDelete(kc);
                CFRelease(kc);
            }
#pragma clang diagnostic pop
        }

        printf("\n[T8] Data-protection keychain, identity query only (no writes)\n");
        {
            CFTypeRef res = NULL;
            OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)@{ (id)kSecUseDataProtectionKeychain: @YES,
                (id)kSecClass: (id)kSecClassIdentity, (id)kSecReturnRef: @YES, (id)kSecMatchLimit: (id)kSecMatchLimitAll }, &res);
            printf("  SecItemCopyMatching: OSStatus %d\n", (int)st);
            if (res) CFRelease(res);
        }

        printf("\n[T9] Secure Enclave ML-DSA-65 key (non-permanent), token blob round trip\n");
        {
            CFErrorRef err = NULL;
            SecKeyRef k = SecKeyCreateRandomKey((__bridge CFDictionaryRef)mldsa65(@{
                (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
                (id)kSecPrivateKeyAttrs: @{ (id)kSecAttrIsPermanent: @NO } }), &err);
            if (!k) printf("  failed: %s\n", E(err));
            else {
                describeKey("private key", k);
                NSData *ext = CFBridgingRelease(SecKeyCopyExternalRepresentation(k, &err));
                printf("  private key external representation: %s\n", ext ? "exported" : "not exportable");
                writePublicKey(k, @"t9-pub.bin");
                sign("message", k, @"t9-sig.bin");
                NSDictionary *a = CFBridgingRelease(SecKeyCopyAttributes(k));
                NSData *blob = a[(__bridge id)kSecAttrTokenOID];
                printf("  kSecAttrTokenOID blob: %lu bytes\n", (unsigned long)blob.length);
                CFRelease(k);

                SecKeyRef r = SecKeyCreateWithData((__bridge CFDataRef)[NSData data], (__bridge CFDictionaryRef)mldsa65(@{
                    (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
                    (id)kSecAttrKeyClass: (id)kSecAttrKeyClassPrivate,
                    (__bridge id)kSecAttrTokenOID: blob }), &err);
                printf("  SecKeyCreateWithData(kSecAttrTokenOID=blob): %s\n", r ? "key restored" : E(err));
                if (r) { sign("restored key", r, @"t9-restored-sig.bin"); CFRelease(r); }
            }
        }
        if (cert) CFRelease(cert);
    }
    return 0;
}
```

</details>

<details>
<summary><code>verify.go</code>: checks the signatures with <code>crypto/mldsa</code></summary>

```go
// verify.go: checks every signature the probe wrote with Go's crypto/mldsa.
//
// Run: go run verify.go <fixture dir> <out dir>
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	fixtures, out := os.Args[1], os.Args[2]
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return nil
		}
		return b
	}
	msg := read("msg.bin")

	certPEM, err := os.ReadFile(filepath.Join(fixtures, "pqserver.crt"))
	if err != nil {
		panic(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(err)
	}
	certKey := cert.PublicKey.(*mldsa.PublicKey)

	rawKey := func(name string) *mldsa.PublicKey {
		b := read(name)
		if b == nil {
			return nil
		}
		k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
		if err != nil {
			fmt.Printf("%s is not a raw ML-DSA-65 public key: %v\n", name, err)
			return nil
		}
		return k
	}

	for _, c := range []struct {
		sig     string
		key     *mldsa.PublicKey
		context string
	}{
		{"t2-sig.bin", rawKey("t2-pub.bin"), ""},
		{"t2-ctx-sig.bin", rawKey("t2-pub.bin"), "ghostunnel"},
		{"t3-fx-pub-expanded-sig.bin", certKey, ""},
		{"t3-fx-expanded-pub-sig.bin", certKey, ""},
		{"t9-sig.bin", rawKey("t9-pub.bin"), ""},
		{"t9-restored-sig.bin", rawKey("t9-pub.bin"), ""},
	} {
		sig := read(c.sig)
		switch {
		case sig == nil:
			fmt.Printf("%-28s not produced\n", c.sig)
		case c.key == nil:
			fmt.Printf("%-28s no public key to check against\n", c.sig)
		default:
			err := mldsa.Verify(c.key, msg, sig, &mldsa.Options{Context: c.context})
			result := "valid"
			if err != nil {
				result = "INVALID (" + err.Error() + ")"
			}
			fmt.Printf("%-28s context=%-12q %s\n", c.sig, c.context, result)
		}
	}

	// The private key external representation of T2 should be public || expanded.
	if ext, pub := read("t2-priv-external.bin"), read("t2-pub.bin"); ext != nil && pub != nil {
		fmt.Printf("t2 private external representation starts with the public key: %v (%d = %d + %d)\n",
			string(ext[:len(pub)]) == string(pub), len(ext), len(pub), len(ext)-len(pub))
	}
}
```

</details>

### Output from the reference run

Signatures are randomized, so their bytes differ on every run, but the sizes and results stay the same.

```
== key material
fx-seed.bin                 32 bytes
fx-expanded.bin           4032 bytes
fx-pub-expanded.bin       5984 bytes
fx-expanded-pub.bin       5984 bytes
== probe
Version 27.2.1 (Build 26B131)
kSecAttrKeyTypeMLDSA=111 kSecAttrKeySizeMLDSA65=65 kSecKeyAlgorithmMLDSASignatureMessage=algid:sign:ML-DSA:message

[T1] SecKeyCreateRandomKey, ML-DSA-65, without kSecUseDataProtectionKeychain
  failed: Error Domain=NSOSStatusErrorDomain Code=-4 "inconsistent parameters for CDSA key generation" (kCFMessagePortTransportError / kCSIdentityDeletedErr / unimpErr: /  / unimplemented core routine) UserInfo={numberOfErrorsDeep=0, NSDescription=inconsistent parameters for CDSA key generation}

[T2] SecKeyCreateRandomKey, ML-DSA-65, kSecUseDataProtectionKeychain=YES (non-permanent)
  private key: algorithmId=10 type=111 size=65 blockSize=4032 token=none canSign=1
  private key external representation: 5984 bytes
  public key external representation: 1952 bytes (t2-pub.bin)
  message: SecKeyCreateSignature -> 3309-byte signature (t2-sig.bin)
  SecKeyCreateMLDSASignature(context="ghostunnel"): 3309-byte signature (t2-ctx-sig.bin)
  SecKeyVerifySignature on public key: 1

[T3] SecKeyCreateWithData, private key material of the pqserver fixture
  fx-seed.bin (32 bytes): Error Domain=NSOSStatusErrorDomain Code=-50 "ML-DSA private key creation from data failed" (paramErr: error in user parameter list) UserInfo={numberOfErrorsDeep=0, NSDescription=ML-DSA private key creation from data failed}
  fx-expanded.bin (4032 bytes): Error Domain=NSOSStatusErrorDomain Code=-50 "ML-DSA private key creation from data failed" (paramErr: error in user parameter list) UserInfo={numberOfErrorsDeep=0, NSDescription=ML-DSA private key creation from data failed}
  fx-pub-expanded.bin (5984 bytes): imported
    imported key: SecKeyCreateSignature -> 3309-byte signature (t3-fx-pub-expanded-sig.bin)
  fx-expanded-pub.bin (5984 bytes): imported
    imported key: SecKeyCreateSignature -> 3309-byte signature (t3-fx-expanded-pub-sig.bin)

[T4] SecCertificateCreateWithData + SecCertificateCopyKey on pqserver.crt
  certificate: parsed
  subject summary: pqserver
  SecCertificateCopyKey: NULL

[T5] SecIdentityCreate(pqserver.crt, imported pqserver key) in memory
  SecIdentityCreate raised NSInvalidArgumentException: SecKeyCopyExternalRepresentation called with NULL SecKeyRef

[T6] SecPKCS12Import, kSecImportToMemoryOnly=YES
  pqserver.p12: OSStatus -26275, 0 items
  pqserver-seed-priv.p12: OSStatus -26275, 0 items

[T7] SecPKCS12Import into a temporary file-based keychain, then identity and key queries
  SecKeychainCreate: OSStatus 0
  SecPKCS12Import: OSStatus -26275, 0 items
  SecItemCopyMatching(idnt): OSStatus -25300, 0 results
  SecItemCopyMatching(keys): OSStatus -25300, 0 results
  SecItemCopyMatching(cert): OSStatus -25300, 0 results

[T8] Data-protection keychain, identity query only (no writes)
  SecItemCopyMatching: OSStatus -25300

[T9] Secure Enclave ML-DSA-65 key (non-permanent), token blob round trip
  private key: algorithmId=10 type=111 size=65 blockSize=0 token=com.apple.setoken canSign=1
  private key external representation: not exportable
  public key external representation: 1952 bytes (t9-pub.bin)
  message: SecKeyCreateSignature -> 3309-byte signature (t9-sig.bin)
  kSecAttrTokenOID blob: 2177 bytes
  SecKeyCreateWithData(kSecAttrTokenOID=blob): key restored
  restored key: SecKeyCreateSignature -> 3309-byte signature (t9-restored-sig.bin)
== verify with crypto/mldsa
t2-sig.bin                   context=""           valid
t2-ctx-sig.bin               context="ghostunnel" valid
t3-fx-pub-expanded-sig.bin   context=""           valid
t3-fx-expanded-pub-sig.bin   context=""           INVALID (mldsa: invalid signature)
t9-sig.bin                   context=""           valid
t9-restored-sig.bin          context=""           valid
t2 private external representation starts with the public key: true (5984 = 1952 + 4032)
```

### OSStatus codes

| Code | Name |
|---|---|
| -4 | `unimpErr` |
| -50 | `errSecParam` |
| -25300 | `errSecItemNotFound` |
| -26275 | `errSecDecode` |
| -34018 | `errSecMissingEntitlement` (not observed) |
