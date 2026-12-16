> [!WARNING]
> **This page was written by AI.** Claude Code (Claude Opus 5.5) wrote the benchmark programs, ran the measurements and wrote this report on 2026-12-16, at a maintainer's request. **All measurements come from a single Apple silicon Mac running macOS.** They are not representative of Linux or of x86-64 servers, where most Ghostunnel deployments run and where both libraries use different assembly code paths. A follow-up run on Linux will add Linux results to this page. Reproduce the numbers before relying on them.

# Post-quantum TLS on macOS: Go and OpenSSL performance (research notes)

This page measures what the move to post-quantum cryptography costs a Ghostunnel deployment. It covers ML-KEM key exchange (FIPS 203) and ML-DSA certificates (FIPS 204), with RSA, ECDSA (P-256, P-384, P-521), Ed25519 and classical ECDH as the baseline. It compares Go's `crypto` packages (which Ghostunnel uses) with OpenSSL 3.6 and 4.1, at four levels:

1. encoded sizes of keys, signatures, certificates and key shares,
2. individual cryptographic operations,
3. complete TLS 1.3 handshakes, including bytes on the wire and Go ↔ OpenSSL interoperability,
4. a Ghostunnel server under connection load.

All the programs are included at the end of the page.

## Summary

| Topic | Result (macOS, Apple M4 Pro) |
|---|---|
| ML-KEM cost | ML-KEM-768 costs about as much as X25519 (23–32 µs per step). The default hybrid, X25519MLKEM768, adds 60–100 µs of CPU per handshake (both peers together) over X25519 alone: 362 vs 265 µs in Go, 380 vs 299 µs in OpenSSL 4.1 |
| ML-KEM size | X25519MLKEM768 key shares are 1,216 bytes (client) and 1,120 bytes (server), against 32 bytes for X25519. The ClientHello grows from about 0.3 KB to about 1.5 KB, which no longer fits in one 1,500-byte packet. It still fits in the initial congestion window, so it adds no round trip |
| Go's default ClientHello | A default Go 1.27 client sends **two** key shares, X25519MLKEM768 and P-384. Against a server that picks the hybrid, the P-384 share is wasted work: 437 µs per handshake against 362 µs with only the hybrid share |
| P-384 | Go 1.27 prefers P-384 over X25519 and P-256 among classical groups (`tlsdemote256ecc`). On this machine P-384 ECDH is 9–10× slower than P-256 in Go. If ML-KEM is disabled (`GODEBUG=tlsmlkem=0`), a Ghostunnel server negotiates P-384 and spends 42% more CPU per connection (1,047 vs 738 µs) |
| ML-DSA signing | ML-DSA signing is 12–27× slower than ECDSA P-256 or Ed25519 signing (mean 184–337 µs in Go). Its latency varies widely: for ML-DSA-65 the median is 235 µs, p99 1.2 ms and the maximum 2.4 ms, in both Go and OpenSSL |
| ML-DSA verification | ML-DSA verification is cheap: ML-DSA-44 verifies in 51 µs (Go) and 41 µs (OpenSSL 4.1), close to ECDSA P-256 (34–36 µs) and far below P-384 (216–329 µs) |
| ML-DSA sizes | An ML-DSA-65 certificate is 5.7 KB (ECDSA P-256: 0.5 KB). A leaf plus intermediate ML-DSA-65 chain is 11.3 KB. The server's first flight grows from 2.5 KB to 16.0 KB, above the common 14.6 KB TCP initial congestion window (10 segments) |
| Mixed chains | An ML-DSA leaf issued by ECDSA CAs keeps the server's first flight at 6.0–9.5 KB (ML-DSA-44 to -87), below the initial window. In Go it uses 6–23% less CPU per handshake than a pure ML-DSA chain, more for the larger parameter sets |
| Go ↔ OpenSSL with ML-DSA | **Fails** when the CA certificates are signed with ML-DSA, in both directions. Go 1.27 omits ML-DSA from `signature_algorithms_cert` on purpose ([go.dev/issue/82536](https://go.dev/issue/82536)), and OpenSSL enforces that list. ML-DSA leaf certificates under ECDSA CAs interoperate |
| ML-DSA private keys | Go's `crypto/x509` rejects OpenSSL's default ML-DSA private key encoding (seed and expanded key). Ghostunnel already converts such keys when it loads them. Loading an ML-DSA key costs 41–168 µs in both libraries, about as much as generating it |
| Handshake cost | Full mTLS handshake, both peers together, default key exchange: ECDSA P-256 0.58 ms, Ed25519 0.52 ms, ML-DSA-44 1.06 ms, ML-DSA-65 1.50 ms, ML-DSA-87 1.89 ms (Go). OpenSSL 4.1 is within 7% of Go for P-256 and ML-DSA chains. Go is 1.4–1.8× slower with RSA-2048 and P-384 chains |
| Ghostunnel under load | Switching both sides of an mTLS connection from ECDSA P-256 to ML-DSA-65 raises Ghostunnel's CPU per connection by 85% (738 → 1,365 µs). Throughput drops 26% (5,448 → 4,006 connections/s) and p99 latency rises from 13.3 to 16.2 ms, with the load generator on the same machine |
| Memory | An idle Ghostunnel connection with ML-DSA-65 chains on both sides takes about 208 KiB of resident memory against 108 KiB with ECDSA P-256 |
| Session resumption | Go's session tickets contain the peer's certificate chain plus its verified chain. With ML-DSA-65 that makes a 24 KB ClientHello and a 24 KB NewSessionTicket (OpenSSL: 7.5 KB). On macOS (and Windows), Go also re-verifies the stored chain on every resumption, so a resumed ML-DSA-65 handshake still costs 761 µs (OpenSSL: 320 µs) |
| Go FIPS mode | `GODEBUG=fips140=on` makes key generation 4–8× slower, because of pairwise consistency tests. That includes the ephemeral key shares: the X25519MLKEM768 client share costs 2× as much. Signing, verification and encapsulation are unchanged |
| OpenSSL 3.6 → 4.1 | OpenSSL 4.1.1 needs 13–19% less time than 3.6.3 for ML-DSA signing and verification. The 4.1 server accepts SecP256r1MLKEM768 by default; 3.6 does not |

## Background

### The two halves of the transition

A TLS 1.3 handshake uses public-key cryptography for two things:

- **Key exchange** protects the session against an attacker who records traffic today and gets a quantum computer later. The post-quantum replacement is ML-KEM, normally combined with a classical ECDH group in a *hybrid* so that the connection is at least as strong as the classical part. The IANA code points are X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED). Pure ML-KEM groups also exist (MLKEM512/768/1024).
- **Authentication** (certificate chains and the CertificateVerify signature) only has to resist an attacker who has a quantum computer during the handshake. The post-quantum replacement is ML-DSA (`mldsa44`, `mldsa65` and `mldsa87`, code points 0x0904 to 0x0906).

The two can be adopted independently. Key exchange changes only software, while authentication also means issuing new certificates.

### What Ghostunnel controls

Ghostunnel builds its `tls.Config` from Go's defaults. It sets minimum and maximum versions and (for TLS 1.2) cipher suites, but no `CurvePreferences` and no signature algorithm preferences. In Ghostunnel the key exchange is therefore what Go 1.27 does by default, adjustable only through `GODEBUG`:

```go
// crypto/tls/defaults.go (Go 1.27.5)
func defaultCurveEnabled(c CurveID) bool {
	switch c {
	case X25519, CurveP256, CurveP384, CurveP521:
		return true
	case X25519MLKEM768:
		return tlsmlkem.Value() != "0"
	case SecP256r1MLKEM768, SecP384r1MLKEM1024:
		return tlsmlkem.Value() != "0" && tlssecpmlkem.Value() != "0"
	default:
		return false
	}
}

func curvePreferenceOrder() []CurveID {
	classical := []CurveID{CurveP384, CurveP521, X25519, CurveP256}
	if tlsdemote256ecc.Value() == "0" {
		classical = []CurveID{X25519, CurveP256, CurveP384, CurveP521}
	}
	return slices.Concat([]CurveID{
		X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024,
	}, classical)
}
```

Pure MLKEM1024 is supported but not enabled by default. A Go client sends one key share for its first group. With default settings it adds a P-384 share as a fallback:

```go
// crypto/tls/handshake_client.go (Go 1.27.5)
groups := curves[:1]
p384Fallback := len(c.CurvePreferences) == 0 && curves[0] == X25519MLKEM768 &&
	slices.Contains(curves, CurveP384) && tlsdemote256ecc.Value() != "0"
if p384Fallback {
	groups = []CurveID{X25519MLKEM768, CurveP384}
}
```

The X25519 component of the hybrid could serve as a standalone X25519 share. With the P-384 fallback that standalone share is dropped. So the default Go ClientHello carries X25519MLKEM768 plus P-384 (1,216 + 97 bytes of key shares). OpenSSL's default client sends X25519MLKEM768 plus X25519 (1,216 + 32 bytes).

### ML-DSA in Go's TLS stack

Go 1.27 negotiates `mldsa44`, `mldsa65` and `mldsa87` and lists them first in `signature_algorithms`. It deliberately leaves them out of `signature_algorithms_cert`, the extension that says which signatures the peer may use *inside certificates*:

```go
// crypto/tls/common.go (Go 1.27.5)
case MLDSA44, MLDSA65, MLDSA87:
	// Omit ML-DSA from signature_algorithms_cert in Go 1.27 to work
	// around non-compliant middleboxes. See https://go.dev/issue/82536.
	if isCert {
		return true
	}
```

Go itself still accepts ML-DSA-signed certificates. The section on interoperability shows what this does with OpenSSL peers.

Go represents an ML-DSA private key only by its 32-byte seed. `crypto/x509` rejects the PKCS#8 encoding that OpenSSL writes by default, which holds both the seed and the expanded key:

```
x509: ML-DSA private keys with both seed and expanded key are not supported, use e.g. "openssl pkey -provparam ml-dsa.output_formats=seed-only" to convert to a seed-only key
```

Ghostunnel converts such keys itself when it loads them (`internal/mldsakey`). Other Go programs need the conversion above.

## Environment

| | |
|---|---|
| Hardware | Mac16,8 (Apple M4 Pro: 10 performance cores, 4 efficiency cores; 24 GB), on mains power |
| OS | macOS 27.2.1 (26B131) |
| Go | go1.27.5 darwin/arm64 (`crypto/mldsa`, `crypto/mlkem`, `crypto/tls`, FIPS module in-tree) |
| OpenSSL | 3.6.3 (9 Jun 2026) and 4.1.1 (1 Dec 2026), Homebrew bottles (`openssl@3`, `openssl@4`) |
| Compiler | Apple clang 21.0.0, `-O2` |
| Ghostunnel | `master` at `cbf8c6d8`, built with `go build` |
| Certificates | Generated by `gen.sh` with OpenSSL 4.1.1: root → intermediate → leaf for each algorithm, plus ML-DSA leaves issued by the ECDSA P-256 CAs |

## Methodology

- **Same operations in both libraries.** The Go benchmarks (`gobench/`) and the C harnesses (`osslbench.c` and `osslhs.c`) do the same operations, matched one to one:
  - Every signature covers the same 130-byte TLS 1.3 CertificateVerify content.
  - Each algorithm uses the hash and padding of its TLS 1.3 scheme: RSA-PSS with SHA-256; ECDSA with SHA-256, SHA-384 or SHA-512; pure ML-DSA with an empty context.
  - Key exchange is split into the three steps of a handshake: client key share, server response (ECDH or encapsulation), and client completion.
  - The OpenSSL harness creates and frees its EVP contexts for every operation, as libssl does for every handshake.
- **Repetitions.** Primitive benchmarks ran 10 times for 1 s each and handshake benchmarks 6 times. Tables give the median.
  - Across repetitions, results were within ±5% of the median (most within ±3%).
  - Key generation for RSA varies more by nature (±25–90%).
  - Go key generation and signing were rerun because one run overlapped another job. The rerun agreed with the first run within the noise.
  - All numbers are single-threaded wall-clock times in microseconds unless stated otherwise.
- **Signing latency distribution.** `signdist` (Go) and `osslbench -dist` time each signature separately for 3 s per algorithm.
- **Handshakes.**
  - Client and server run in one process, so the time per handshake is both peers' work together. Go uses an in-memory buffered pipe; OpenSSL uses memory BIOs.
  - Each handshake ends with one byte of application data from the server, so that the client also processes any NewSessionTicket.
  - Byte counts are TLS record bytes in each direction. "Server first flight" is everything the server sends before it reads the client's second flight: ServerHello through Finished, including CertificateRequest with mTLS.
  - Running the Go handshake benchmarks with `GOMAXPROCS=1` gave the same times as with 14, so goroutine scheduling does not inflate the Go numbers.
- **Interoperability.** `interop.sh` runs a Go client or server (`goside`) against `openssl s_server` and `s_client`, with mTLS. It records:
  - the negotiated group,
  - whether a HelloRetryRequest happened,
  - the peer's first-flight size.
- **Ghostunnel end-to-end.**
  - `loadgen` starts the Ghostunnel binary in server mode with `--allow-all --quiet=all`, in front of an echo backend on a UNIX socket.
  - It opens mTLS connections from 1 or 32 concurrent workers. Each connection sends one byte, reads it back through the backend, and closes.
  - CPU time is Ghostunnel's user plus system time (from `ps`) divided by the number of connections. Memory is the growth in Ghostunnel's resident set after opening 1,000 idle connections.
  - Every configuration ran 3 times for 5 s; tables give the median.
  - The load generator runs on the same machine and also uses CPU, so connections per second is a relative figure. CPU per connection is the more robust one.
  - Clients close with a TCP reset (`SO_LINGER` 0), because at these rates TIME_WAIT sockets exhaust macOS's ephemeral port range within seconds.
- **Verification.** Every signature and handshake in the benchmarks was checked, and a failure aborts the run. The interop runs check certificate chains and hostnames on both sides.

## Findings

### Sizes

Encoded sizes, from `cmd/sizes` (Go) on the certificates OpenSSL generated. "PKCS#8, OpenSSL" is OpenSSL 4.1's default private key encoding (seed and expanded key for ML-DSA). "PKCS#8, Go" is what `x509.MarshalPKCS8PrivateKey` writes (seed only).

| Algorithm | Public key (raw) | SubjectPublicKeyInfo | Signature in leaf cert | Private key, PKCS#8, OpenSSL | Private key, PKCS#8, Go | Leaf cert | Intermediate cert | Root cert | Leaf + intermediate |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| RSA-2048 | 256 | 294 | 256 | 1,218 | 1,217 | 938 | 870 | 863 | 1,808 |
| RSA-3072 | 384 | 422 | 384 | 1,794 | 1,794 | 1,195 | 1,127 | 1,119 | 2,322 |
| ECDSA P-256 | 65 | 91 | 70 | 138 | 138 | 538 | 467 | 461 | 1,005 |
| ECDSA P-384 | 97 | 120 | 102 | 185 | 185 | 599 | 531 | 521 | 1,130 |
| ECDSA P-521 | 133 | 158 | 139 | 241 | 241 | 676 | 603 | 597 | 1,279 |
| Ed25519 | 32 | 44 | 64 | 48 | 48 | 479 | 411 | 403 | 890 |
| ML-DSA-44 | 1,312 | 1,334 | 2,420 | 2,626 | 54 | 4,139 | 4,071 | 4,063 | 8,210 |
| ML-DSA-65 | 1,952 | 1,974 | 3,309 | 4,098 | 54 | 5,667 | 5,600 | 5,592 | 11,267 |
| ML-DSA-87 | 2,592 | 2,614 | 4,627 | 4,962 | 54 | 7,626 | 7,557 | 7,550 | 15,183 |

Mixed chains (ML-DSA leaf, ECDSA P-256 intermediate and root; the leaf signature is ECDSA):

| Leaf key | Leaf cert | Intermediate cert | Leaf + intermediate |
|---|--:|--:|--:|
| ML-DSA-44 | 1,782 | 467 | 2,249 |
| ML-DSA-65 | 2,421 | 467 | 2,888 |
| ML-DSA-87 | 3,062 | 467 | 3,529 |

ECDSA signatures are DER-encoded and vary in length: P-256 69–72 bytes (mean 71.0), P-384 101–104 (103.0), P-521 136–139 (138.5).

Key shares (key_share entry payloads):

| Group | Client share (bytes) | Server share (bytes) |
|---|--:|--:|
| x25519 | 32 | 32 |
| secp256r1 | 65 | 65 |
| secp384r1 | 97 | 97 |
| secp521r1 | 133 | 133 |
| MLKEM512 (FIPS 203, OpenSSL only) | 800 | 768 |
| MLKEM768 | 1,184 | 1,088 |
| MLKEM1024 | 1,568 | 1,568 |
| X25519MLKEM768 | 1,216 | 1,120 |
| SecP256r1MLKEM768 | 1,249 | 1,153 |
| SecP384r1MLKEM1024 | 1,665 | 1,665 |

Hybrid shares are the concatenation of their parts. Go has no ML-KEM-512, so the table gives FIPS 203 sizes for it.

### Signature operations

Mean time per operation, µs:

| Algorithm | Op | Go 1.27.5 | OpenSSL 3.6.3 | OpenSSL 4.1.1 |
|---|---|--:|--:|--:|
| RSA-2048 | sign | 710 | 340 | 327 |
| RSA-2048 | verify | 21.7 | 10.6 | 10.3 |
| RSA-3072 | sign | 1,980 | 981 | 946 |
| RSA-3072 | verify | 59.1 | 20.6 | 19.7 |
| ECDSA P-256 | sign | 15.5 | 12.3 | 11.7 |
| ECDSA P-256 | verify | 35.8 | 34.2 | 33.8 |
| ECDSA P-384 | sign | 113 | 103 | 103 |
| ECDSA P-384 | verify | 329 | 218 | 216 |
| ECDSA P-521 | sign | 269 | 134 | 132 |
| ECDSA P-521 | verify | 858 | 235 | 233 |
| Ed25519 | sign | 12.6 | 16.2 | 16.3 |
| Ed25519 | verify | 26.2 | 40.0 | 38.6 |
| ML-DSA-44 | sign | 184 | 244 | 201 |
| ML-DSA-44 | verify | 51.2 | 47.4 | 40.9 |
| ML-DSA-65 | sign | 304 | 398 | 322 |
| ML-DSA-65 | verify | 80.4 | 72.5 | 62.9 |
| ML-DSA-87 | sign | 337 | 467 | 386 |
| ML-DSA-87 | verify | 131 | 116 | 101 |

Key generation, key loading, certificate parsing and chain verification, µs:

| Algorithm | Op | Go 1.27.5 | OpenSSL 3.6.3 | OpenSSL 4.1.1 |
|---|---|--:|--:|--:|
| RSA-2048 | key generation | 37,607 | 23,275 | 24,471 |
| RSA-2048 | load PKCS#8 key | 95.9 | 7.8 | 7.9 |
| RSA-2048 | parse certificate | 2.1 | 10.1 | 10.2 |
| RSA-2048 | verify 2-signature chain | 45.3 | 23.6 | 21.0 |
| RSA-3072 | key generation | 156,096 | 91,092 | 82,725 |
| RSA-3072 | load PKCS#8 key | 201 | 8.3 | 8.4 |
| RSA-3072 | parse certificate | 2.2 | 10.7 | 10.4 |
| RSA-3072 | verify 2-signature chain | 125 | 42.8 | 40.1 |
| ECDSA P-256 | key generation | 7.3 | 8.0 | 7.5 |
| ECDSA P-256 | load PKCS#8 key | 7.9 | 14.0 | 15.3 |
| ECDSA P-256 | parse certificate | 2.2 | 13.2 | 13.1 |
| ECDSA P-256 | verify 2-signature chain | 75.2 | 73.7 | 70.1 |
| ECDSA P-384 | key generation | 72.7 | 73.3 | 73.1 |
| ECDSA P-384 | load PKCS#8 key | 73.2 | 20.4 | 21.4 |
| ECDSA P-384 | parse certificate | 2.5 | 15.7 | 16.0 |
| ECDSA P-384 | verify 2-signature chain | 671 | 441 | 435 |
| ECDSA P-521 | key generation | 185 | 73.6 | 73.9 |
| ECDSA P-521 | load PKCS#8 key | 183 | 21.4 | 22.9 |
| ECDSA P-521 | parse certificate | 2.7 | 16.0 | 16.2 |
| ECDSA P-521 | verify 2-signature chain | 1,745 | 477 | 478 |
| Ed25519 | key generation | 10.2 | 16.3 | 16.3 |
| Ed25519 | load PKCS#8 key | 10.4 | 18.7 | 18.7 |
| Ed25519 | parse certificate | 2.0 | 8.6 | 8.7 |
| Ed25519 | verify 2-signature chain | 55.4 | 84.3 | 80.5 |
| ML-DSA-44 | key generation | 73.4 | 44.2 | 39.4 |
| ML-DSA-44 | load PKCS#8 key | 72.5 | 45.4 | 41.3 |
| ML-DSA-44 | parse certificate | 3.7 | 10.7 | 10.5 |
| ML-DSA-44 | verify 2-signature chain | 110 | 101 | 85.5 |
| ML-DSA-65 | key generation | 130 | 82.6 | 74.3 |
| ML-DSA-65 | load PKCS#8 key | 114 | 76.5 | 68.1 |
| ML-DSA-65 | parse certificate | 4.3 | 11.6 | 11.3 |
| ML-DSA-65 | verify 2-signature chain | 171 | 156 | 132 |
| ML-DSA-87 | key generation | 169 | 108 | 98.9 |
| ML-DSA-87 | load PKCS#8 key | 168 | 111 | 103 |
| ML-DSA-87 | parse certificate | 5.0 | 11.9 | 12.3 |
| ML-DSA-87 | verify 2-signature chain | 270 | 242 | 210 |

Observations:

- **ML-DSA signing is the most expensive common operation.** Mean ML-DSA-65 signing is 20× ECDSA P-256 in Go and 27× in OpenSSL 4.1. Go signs ML-DSA in less time than OpenSSL (6–13% less than 4.1, 24–28% less than 3.6). OpenSSL 4.1 verifies in 20–23% less time than Go.
- **ML-DSA verification costs little more than ECDSA P-256 verification**, and is much cheaper than P-384 or P-521 verification. A two-signature ML-DSA-44 chain verifies faster than a P-384 chain in both libraries.
- **Go is slower than OpenSSL for RSA (2–3×) and P-521 (2–4×).** Go has no assembly for P-521 on arm64. Go is faster for Ed25519 and certificate parsing, and for P-256 key generation.
- **Loading an ML-DSA private key expands the seed**, which costs about as much as generating a key: 72–168 µs in Go, 41–111 µs in OpenSSL. OpenSSL takes as long for its seed-and-expanded encoding as for seed-only, which is consistent with it deriving the key from the seed whenever a seed is present. For Ghostunnel this is a one-time cost per key load or reload.
- **Go loads RSA private keys slowly** (96–201 µs against 8 µs in OpenSSL), because `crypto/x509` validates and precomputes RSA keys when parsing them.

### ML-DSA signing latency varies widely

ML-DSA signing repeats an internal loop until a candidate signature passes its bound checks (rejection sampling), so the time per signature varies. Per-signature latency in µs, 3 s per algorithm:

| Algorithm | Library | p50 | p90 | p99 | p99.9 | max | p99 / p50 |
|---|---|--:|--:|--:|--:|--:|--:|
| ECDSA P-256 | Go | 15.6 | 16.4 | 21.2 | 65.5 | 206 | 1.4× |
| ECDSA P-256 | OpenSSL 4.1.1 | 11.7 | 11.8 | 12.0 | 18.9 | 53.2 | 1.0× |
| Ed25519 | Go | 12.3 | 12.9 | 13.2 | 20.8 | 184 | 1.1× |
| Ed25519 | OpenSSL 4.1.1 | 16.2 | 16.5 | 16.7 | 24.5 | 70.0 | 1.0× |
| RSA-2048 | Go | 707 | 716 | 741 | 752 | 857 | 1.0× |
| RSA-2048 | OpenSSL 4.1.1 | 320 | 336 | 507 | 521 | 533 | 1.6× |
| ML-DSA-44 | Go | 136 | 389 | 731 | 1,011 | 1,494 | 5.4× |
| ML-DSA-44 | OpenSSL 4.1.1 | 150 | 367 | 689 | 1,011 | 1,444 | 4.6× |
| ML-DSA-65 | Go | 235 | 615 | 1,214 | 1,679 | 2,399 | 5.2× |
| ML-DSA-65 | OpenSSL 4.1.1 | 264 | 617 | 1,216 | 1,820 | 2,358 | 4.6× |
| ML-DSA-87 | Go | 264 | 668 | 1,306 | 1,987 | 2,918 | 5.0× |
| ML-DSA-87 | OpenSSL 4.1.1 | 316 | 710 | 1,277 | 1,833 | 2,688 | 4.0× |

For ML-DSA, p99 is 4–5.4× the median and the slowest signatures take about 10× the median. The two implementations have almost identical distributions, as expected for a property of the algorithm. Under load, a TLS server will see this as handshake latency variance. In the end-to-end test, p99 latency with ML-DSA chains at one worker was 1.6–1.8× the median, against 1.3× for ECDSA P-256.

### Key exchange operations

Time per step in µs. "Client total" is the client's two steps (share and finish), "server" is one step:

| Group | Go: client share | Go: server | Go: client finish | Go: client total | OpenSSL 4.1.1: client share | server | client finish | client total | OpenSSL 3.6.3: client total | server |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| x25519 | 22.4 | 44.6 | 22.3 | 44.7 | 16.1 | 35.1 | 20.7 | 36.8 | 37.1 | 35.3 |
| secp256r1 | 6.9 | 32.4 | 25.4 | 32.3 | 10.2 | 40.8 | 30.3 | 40.5 | 42.9 | 43.9 |
| secp384r1 | 71.4 | 301 | 230 | 301 | 85.5 | 240 | 156 | 242 | 254 | 254 |
| secp521r1 | 180 | 799 | 618 | 798 | 81.0 | 223 | 140 | 221 | 231 | 227 |
| MLKEM512 | – | – | – | – | 14.6 | 15.4 | 17.0 | 31.6 | 32.0 | 15.5 |
| MLKEM768 | 28.7 | 29.5 | 32.0 | 60.7 | 23.5 | 22.9 | 24.3 | 47.7 | 48.3 | 23.6 |
| MLKEM1024 | 44.7 | 47.5 | 50.4 | 95.1 | 35.9 | 33.2 | 32.2 | 68.1 | 68.2 | 34.0 |
| X25519MLKEM768 | 52.4 | 75.4 | 54.9 | 107 | 40.4 | 59.2 | 44.0 | 84.4 | 85.1 | 60.0 |
| SecP256r1MLKEM768 | 36.8 | 64.3 | 58.6 | 95.4 | 35.8 | 64.0 | 51.8 | 87.7 | 92.0 | 72.2 |
| SecP384r1MLKEM1024 | 118 | 352 | 283 | 402 | 121 | 269 | 185 | 306 | 317 | 283 |

Observations:

- **ML-KEM-768 is as cheap as X25519.** Each ML-KEM-768 step costs 23–32 µs, comparable to X25519 (16–45 µs). ML-KEM-1024 costs about 1.5× ML-KEM-768.
- **Hybrid groups cost about the sum of their parts.** X25519MLKEM768 costs 1.7–2.4× X25519. SecP384r1MLKEM1024 is dominated by its P-384 component.
- **P-384 and P-521 ECDH are slow.** In Go, a P-384 server step takes 301 µs, against 32 µs for P-256. Go has assembly for P-256 on arm64 but not for P-384 or P-521. OpenSSL's P-384 is also 6× its P-256.

### TLS 1.3 handshakes

Time for a complete handshake, both peers together, in µs. First, the key exchange alone varied, with server authentication only. "Default" means each library's own default groups and key shares, so the Go and OpenSSL clients send different shares (see Background).

| Client key exchange | Cert | Go | OpenSSL 3.6.3 | OpenSSL 4.1.1 | Client→server bytes (Go / OpenSSL 4.1) | Server first flight (Go / OpenSSL 4.1) |
|---|---|--:|--:|--:|--:|--:|
| default | ECDSA P-256 | 437 | 415 | 397 | 1,617 / 1,582 | 2,457 / 2,469 |
| default | ML-DSA-65 | 884 | 935 | 821 | 1,617 / 1,582 | 15,957 / 15,969 |
| x25519 | ECDSA P-256 | 265 | 317 | 299 | 320 / 342 | 1,368 / 1,380 |
| x25519 | ML-DSA-65 | 715 | 833 | 723 | 320 / 342 | 14,869 / 14,881 |
| secp256r1 | ECDSA P-256 | 235 | 329 | 306 | 353 / 375 | 1,402 / 1,414 |
| secp256r1 | ML-DSA-65 | 683 | 849 | 731 | 353 / 375 | 14,902 / 14,914 |
| secp384r1 | ECDSA P-256 | 779 | 745 | 699 | 385 / 407 | 1,434 / 1,446 |
| secp384r1 | ML-DSA-65 | 1,232 | 1,259 | 1,123 | 385 / 407 | 14,934 / 14,946 |
| X25519MLKEM768 | ECDSA P-256 | 362 | 395 | 380 | 1,504 / 1,526 | 2,457 / 2,469 |
| X25519MLKEM768 | ML-DSA-65 | 813 | 919 | 804 | 1,504 / 1,526 | 15,957 / 15,969 |
| SecP256r1MLKEM768 | ECDSA P-256 | 339 | 408 | 392 | 1,537 / 1,559 | 2,491 / 2,502 |
| SecP256r1MLKEM768 | ML-DSA-65 | 789 | 941 | 821 | 1,537 / 1,559 | 15,990 / 16,002 |
| SecP384r1MLKEM1024 | ECDSA P-256 | 932 | 851 | 831 | 1,953 / 1,975 | 3,001 / 3,015 |
| SecP384r1MLKEM1024 | ML-DSA-65 | 1,377 | 1,367 | 1,240 | 1,953 / 1,975 | 16,502 / 16,514 |
| MLKEM1024 | ECDSA P-256 | 326 | 347 | 348 | 1,856 / 1,878 | 2,906 / 2,917 |
| MLKEM1024 | ML-DSA-65 | 774 | 871 | 766 | 1,856 / 1,878 | 16,405 / 16,417 |

Then the certificate chain varied, with default key exchange. "mTLS" means the client also authenticates with a chain of the same type:

| Certificate chain | mTLS | Go | OpenSSL 3.6.3 | OpenSSL 4.1.1 | Server first flight (Go) | Client→server bytes (Go) |
|---|---|--:|--:|--:|--:|--:|
| RSA-2048 | no | 1,094 | 671 | 652 | 3,445 | 1,617 |
| RSA-2048 | yes | 1,882 | 1,095 | 1,069 | 3,601 | 3,731 |
| ECDSA P-256 | no | 437 | 415 | 397 | 2,457 | 1,617 |
| ECDSA P-256 | yes | 580 | 568 | 576 | 2,610 | 2,745 |
| ECDSA P-384 | no | 1,414 | 1,045 | 1,058 | 2,613 | 1,617 |
| ECDSA P-384 | yes | 2,534 | 1,852 | 1,844 | 2,767 | 2,902 |
| Ed25519 | no | 404 | 417 | 421 | 2,335 | 1,617 |
| Ed25519 | yes | 516 | 601 | 583 | 2,491 | 2,620 |
| ML-DSA-44 | no | 672 | 693 | 636 | 12,011 | 1,617 |
| ML-DSA-44 | yes | 1,062 | 1,147 | 1,014 | 12,167 | 12,296 |
| ML-DSA-65 | no | 884 | 935 | 821 | 15,957 | 1,617 |
| ML-DSA-65 | yes | 1,497 | 1,614 | 1,408 | 16,113 | 16,244 |
| ML-DSA-87 | no | 1,076 | 1,150 | 1,006 | 21,191 | 1,617 |
| ML-DSA-87 | yes | 1,888 | 2,014 | 1,813 | 21,347 | 21,477 |
| ML-DSA-44 leaf, P-256 CAs | no | 630 | 663 | 604 | 6,050 | 1,617 |
| ML-DSA-44 leaf, P-256 CAs | yes | 968 | 1,059 | 979 | 6,203 | 6,338 |
| ML-DSA-65 leaf, P-256 CAs | no | 776 | 840 | 756 | 7,578 | 1,617 |
| ML-DSA-65 leaf, P-256 CAs | yes | 1,261 | 1,419 | 1,292 | 7,731 | 7,866 |
| ML-DSA-87 leaf, P-256 CAs | no | 873 | 960 | 867 | 9,537 | 1,617 |
| ML-DSA-87 leaf, P-256 CAs | yes | 1,453 | 1,666 | 1,507 | 9,690 | 9,823 |

Observations:

- **The hybrid adds 60–100 µs per handshake** over X25519 alone: 97 µs in Go, 81 µs in OpenSSL 4.1, 78 µs in OpenSSL 3.6. That is 2–4% of an ML-DSA-65 mTLS handshake.
- **Go's default P-384 fallback share costs about 75 µs per handshake** (437 vs 362 µs with ECDSA P-256). The client generates the P-384 key even when the server picks the hybrid, which every current Go and OpenSSL server does by default.
- **Cost of ML-DSA chains in a full mTLS handshake (Go):**

  | Chain | Time | vs. ECDSA P-256 (580 µs) |
  |---|--:|--:|
  | ML-DSA-44 | 1,062 µs | 1.8× |
  | ML-DSA-65 | 1,497 µs | 2.6× |
  | ML-DSA-87 | 1,888 µs | 3.3× |

  ML-DSA-44 is about as expensive as RSA-2048 in OpenSSL, and cheaper than RSA-2048 or P-384 in Go. Each mTLS handshake does two signatures (one per peer) and six verifications (a CertificateVerify and two chain signatures per peer). For ML-DSA-65 in Go, that is about 2 × 304 µs of signing and 6 × 80 µs of verification.
- **Mixed chains save CPU and bytes.** An ML-DSA-65 leaf under P-256 CAs saves 16% CPU in Go (1,261 vs 1,497 µs for mTLS) and cuts the server's first flight from 16.1 to 7.7 KB.
- **The server's first flight reaches 12–21 KB with pure ML-DSA chains.** The common TCP initial congestion window is 10 segments, which is 14,480–14,600 bytes of payload with a 1,500-byte MTU. A flight larger than that waits for an ACK before the rest is sent, adding up to one round trip.
  - ML-DSA-65 and ML-DSA-87 chains exceed this window. So does ML-DSA-65 with plain X25519 (14,869 bytes).
  - ML-DSA-44 (12.0 KB) and all mixed chains (6.0–9.7 KB) fit.
  - With mTLS, the client's second flight is just as large.
  - Loopback has a 16 KB MTU, so this effect is not visible in these measurements.
- **No HelloRetryRequest occurred** in any of these handshakes, because the server always had a key share for a group it accepted.

### Session resumption

Ghostunnel's server supports TLS 1.3 session tickets; its client mode does not resume. mTLS, default key exchange:

| Chain | Full mTLS: Go | Resumed: Go | Resumed: OpenSSL 4.1.1 | Resumed client→server bytes (Go / OpenSSL 4.1) | Resumed server→client bytes (Go / OpenSSL 4.1) |
|---|--:|--:|--:|--:|--:|
| ECDSA P-256 | 580 | 472 | 307 | 3,713 / 2,381 | 3,414 / 2,135 |
| ML-DSA-65 | 1,497 | 761 | 320 | 24,243 / 7,501 | 23,961 / 7,255 |

The Go ticket encodes the peer's certificate list and the verified chains (without their leaf):

```
// crypto/tls/ticket.go (Go 1.27.5)
//       CertificateEntry certificate_list<0..2^24-1>;
//       CertificateChain verified_chains<0..2^24-1>; /* excluding leaf */
```

With ML-DSA-65 that is leaf + intermediate + intermediate + root ≈ 22.5 KB. The ticket travels twice: in the NewSessionTicket, and back in the next ClientHello. The resumed ClientHello is larger than the full handshake's entire client side. OpenSSL's ticket holds only the client's leaf certificate (7.5 KB in total).

On macOS (and Windows and iOS), Go also re-verifies the stored chain on every resumption, both in the client (`loadSession`) and in the server (`checkForResumption`). On other systems it only checks that the chain's root is still trusted:

```go
// crypto/tls/common.go (Go 1.27.5), anyValidVerifiedChain
if runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
	opts.Intermediates = x509.NewCertPool()
	// ... full Verify of the stored chain
```

So a resumed ML-DSA-65 handshake in Go costs 761 µs, about half of a full one, while OpenSSL resumes in 320 µs. **This cost is specific to macOS. On Linux, Go's resumption should be much cheaper, which the Linux run should confirm.** In the end-to-end test, resumed ML-DSA-65 connections cost Ghostunnel 920 µs of CPU, against 672 µs for ECDSA P-256 and 666 µs for an ML-DSA-65 leaf under P-256 CAs.

### Go ↔ OpenSSL interoperability

All mTLS. "Go client → OpenSSL server" uses `openssl s_server` with its default groups; "OpenSSL client → Go server" uses `openssl s_client` defaults. Results were identical for OpenSSL 3.6.3 and 4.1.1 except where noted.

**Defaults, and Go's `GODEBUG` switches** (ECDSA P-256 chains):

| Setting on the Go side | Go client → OpenSSL server | OpenSSL client → Go server |
|---|---|---|
| none | X25519MLKEM768 | X25519MLKEM768 |
| `tlsmlkem=0` | X25519, **after a HelloRetryRequest** | X25519 |
| `tlssecpmlkem=0` | X25519MLKEM768 | X25519MLKEM768 |
| `tlsdemote256ecc=0` | X25519MLKEM768 | X25519MLKEM768 |
| `tlsmlkem=0,tlsdemote256ecc=0` | X25519 | X25519 |

With `tlsmlkem=0`, a Go client sends only a P-384 share, the first classical group in Go 1.27's order. OpenSSL's server prefers X25519 and answers with a HelloRetryRequest, which costs a full round trip. With `tlsdemote256ecc=0` as well, the Go client leads with X25519 and the extra round trip disappears.

**One group forced on the client:**

- OpenSSL 3.6's default server list does not include SecP256r1MLKEM768, SecP384r1MLKEM1024 or any pure ML-KEM group, and rejects a Go client that offers only those. OpenSSL 4.1's default server list adds SecP256r1MLKEM768.
- A Go server accepts every hybrid. It accepts pure MLKEM1024 only when configured explicitly (Ghostunnel cannot configure it), and it has no pure MLKEM768.

**Certificate algorithms:**

| Chain | Go client → OpenSSL server | OpenSSL client → Go server |
|---|---|---|
| RSA-2048, ECDSA P-256/P-384/P-521, Ed25519 | ✅ | ✅ |
| ML-DSA-44/65/87 (ML-DSA CAs) | ❌ OpenSSL: `no suitable signature algorithm` | ❌ Go: `client didn't provide a certificate` |
| ML-DSA-44/65/87 leaf under ECDSA P-256 CAs | ✅ | ✅ |

Both failures have the same cause: Go 1.27 leaves ML-DSA out of `signature_algorithms_cert`, and OpenSSL obeys that list strictly.

- A Go client's ClientHello says it cannot validate ML-DSA-signed certificates, so OpenSSL's server finds no acceptable chain and aborts.
- A Go server's CertificateRequest says the same, so OpenSSL's client sends no certificate.

Go-to-Go and OpenSSL-to-OpenSSL connections with pure ML-DSA chains work. A Ghostunnel deployment whose peers include OpenSSL-based software must therefore use mixed chains until a Go release advertises ML-DSA in `signature_algorithms_cert`. In a mixed chain, the CA certificates carry ECDSA signatures and only the leaf key is ML-DSA, which protects the handshake signature but not the chain against a quantum adversary.

### Go FIPS 140-3 mode

`GODEBUG=fips140=on` with the in-tree module (Go 1.27.5). Times in µs:

| Benchmark | Go default | Go `fips140=on` | Ratio |
|---|--:|--:|--:|
| `KeyGen/p256` | 7.3 | 58.1 | 8.0× |
| `KeyGen/p384` | 72.7 | 510 | 7.0× |
| `KeyGen/ed25519` | 10.2 | 49.6 | 4.9× |
| `KeyGen/mldsa44` | 73.4 | 307 | 4.2× |
| `KeyGen/mldsa65` | 130 | 505 | 3.9× |
| `KeyGen/mldsa87` | 169 | 635 | 3.8× |
| `Sign/p256` | 15.5 | 15.8 | 1.0× |
| `Sign/mldsa65` | 304 | 300 | 1.0× |
| `Verify/mldsa65` | 80.4 | 80.8 | 1.0× |
| `KEX/x25519/client-share` | 22.4 | 22.5 | 1.0× |
| `KEX/secp256r1/client-share` | 6.9 | 14.2 | 2.1× |
| `KEX/secp384r1/client-share` | 71.4 | 142 | 2.0× |
| `KEX/MLKEM768/client-share` | 28.7 | 85.7 | 3.0× |
| `KEX/X25519MLKEM768/client-share` | 52.4 | 107 | 2.0× |
| `KEX/X25519MLKEM768/server` | 75.4 | 76.3 | 1.0× |
| `KEX/SecP256r1MLKEM768/client-share` | 36.8 | 101 | 2.7× |

In FIPS mode every new key gets a pairwise consistency test, which signs or encapsulates and then checks the result. That includes the ephemeral keys of every handshake: the client's key share costs 2–3× as much. X25519 key generation is the exception and is unaffected. The server's response uses no new long-term key and is unaffected, except for ECDH groups, whose server step generates a key (P-256: 32 → 40 µs). Signing and verification are unchanged. The module version in use offers ML-DSA. The FIPS 140-3 module v1.0.0 does not, and Go then removes ML-DSA from TLS entirely.

### Ghostunnel end-to-end

Ghostunnel in server mode, mTLS with the same chain type on both sides, Go client defaults unless noted:

| Chain | Client key exchange | Ghostunnel GODEBUG | Resumed | Workers | Connections/s | p50 ms | p99 ms | Ghostunnel CPU µs/conn |
|---|---|---|---|--:|--:|--:|--:|--:|
| ECDSA P-256 | default | default | no | 1 | 1,283 | 0.77 | 0.97 | 461 |
| ECDSA P-256 | default | default | no | 32 | 5,448 | 5.47 | 13.30 | 738 |
| Ed25519 | default | default | no | 1 | 1,506 | 0.64 | 0.91 | 426 |
| Ed25519 | default | default | no | 32 | 5,724 | 5.20 | 12.89 | 688 |
| RSA-2048 | default | default | no | 1 | 469 | 2.11 | 2.37 | 1,153 |
| RSA-2048 | default | default | no | 32 | 3,128 | 9.85 | 19.54 | 1,637 |
| ML-DSA-44 | default | default | no | 1 | 774 | 1.24 | 2.06 | 776 |
| ML-DSA-44 | default | default | no | 32 | 4,640 | 6.56 | 14.14 | 1,111 |
| ML-DSA-65 | default | default | no | 1 | 580 | 1.65 | 2.97 | 1,013 |
| ML-DSA-65 | default | default | no | 32 | 4,006 | 7.58 | 16.15 | 1,365 |
| ML-DSA-87 | default | default | no | 1 | 469 | 2.05 | 3.33 | 1,244 |
| ML-DSA-87 | default | default | no | 32 | 3,469 | 8.82 | 18.14 | 1,621 |
| ML-DSA-44 leaf, P-256 CAs | default | default | no | 1 | 835 | 1.14 | 1.99 | 699 |
| ML-DSA-44 leaf, P-256 CAs | default | default | no | 32 | 4,631 | 6.54 | 14.68 | 1,064 |
| ML-DSA-65 leaf, P-256 CAs | default | default | no | 1 | 652 | 1.45 | 2.74 | 891 |
| ML-DSA-65 leaf, P-256 CAs | default | default | no | 32 | 3,945 | 7.72 | 16.78 | 1,266 |
| ECDSA P-256 | x25519 | default | no | 32 | 6,930 | 4.27 | 10.94 | 692 |
| ECDSA P-256 | secp256r1 | default | no | 32 | 6,853 | 4.31 | 11.06 | 687 |
| ECDSA P-256 | secp384r1 | default | no | 32 | 4,717 | 6.37 | 14.84 | 1,057 |
| ECDSA P-256 | SecP256r1MLKEM768 | default | no | 32 | 5,580 | 5.32 | 13.39 | 772 |
| ECDSA P-256 | SecP384r1MLKEM1024 | default | no | 32 | 4,217 | 7.18 | 15.87 | 1,145 |
| ECDSA P-256 | default | tlsmlkem=0 | no | 32 | 4,379 | 6.92 | 15.77 | 1,047 |
| ECDSA P-256 | default | default | yes | 32 | 6,218 | 4.81 | 11.91 | 672 |
| ML-DSA-65 | default | default | yes | 32 | 5,381 | 5.61 | 12.74 | 920 |
| ML-DSA-65 leaf, P-256 CAs | default | default | yes | 32 | 6,408 | 4.67 | 11.63 | 666 |

Resident memory per idle connection, 1,000 connections:

| Chain | RSS per idle connection (KiB) |
|---|--:|
| ECDSA P-256 | 108 |
| Ed25519 | 104 |
| ML-DSA-44 | 180 |
| ML-DSA-65 | 208 |
| ML-DSA-87 | 200 |
| ML-DSA-65 leaf, P-256 CAs | 159 |

Observations:

- **ML-DSA-65 chains on both sides raise Ghostunnel's CPU per connection by 85%** (738 → 1,365 µs at 32 workers; 461 → 1,013 µs at one worker). Connections per second drop by 26% and p99 latency rises by 2.9 ms.
  - ML-DSA-44 raises CPU by 51%, ML-DSA-87 by 120%.
  - RSA-2048 is as expensive as ML-DSA-87.
- **Mixed chains are cheaper:** an ML-DSA-65 leaf under P-256 CAs costs 1,266 µs.
- **Key exchange choice moves Ghostunnel's CPU per connection by up to 55%** (32 workers, ECDSA P-256):

  | Client key exchange | CPU per connection |
  |---|--:|
  | X25519 | 692 µs |
  | P-256 | 687 µs |
  | X25519MLKEM768 (default) | 738 µs |
  | SecP256r1MLKEM768 | 772 µs |
  | P-384 | 1,057 µs |
  | SecP384r1MLKEM1024 | 1,145 µs |

  With `GODEBUG=tlsmlkem=0` on Ghostunnel and a default Go client, Ghostunnel negotiates P-384 (from the client's fallback share) and spends 1,047 µs.
- **Memory per idle connection roughly doubles with ML-DSA chains.**
  - The growth was not broken down. Candidates are the peer certificates Ghostunnel keeps for each connection (raw and parsed) and TLS buffers sized for the larger handshake messages.
  - ML-DSA-87 measured slightly below ML-DSA-65. A difference of that size is within what allocation size classes can explain.
  - Mixed chains save about half of the increase.

## Observations for Ghostunnel

These follow from the measurements above and are stated without recommending a course of action.

- **Hybrid key exchange is already on.** Ghostunnel built with Go 1.27 negotiates X25519MLKEM768 with Go 1.27 and OpenSSL 3.6 and 4.1 peers in their default settings. It costs about 50 µs more of Ghostunnel's CPU per connection than X25519 and adds about 1.2 KB in each direction. No configuration is needed and none is possible other than `GODEBUG`.
- **`GODEBUG=tlsmlkem=0` makes things worse than going back to X25519.** Because of Go 1.27's P-384 preference, it raises Ghostunnel's CPU per connection by 42%. Against OpenSSL servers it also costs a HelloRetryRequest round trip. Combined with `tlsdemote256ecc=0` it gives plain X25519.
- **ML-DSA certificates are the expensive half**, and the cost is mostly signing. A server that terminates many short connections pays it on every full handshake: about 2× the CPU per connection with ML-DSA-65. Resumption avoids it, but on macOS Go still re-verifies the stored chain on every resumption.
- **Interoperability with OpenSSL peers currently needs mixed chains**, while Go leaves ML-DSA out of `signature_algorithms_cert`.
- **ML-DSA-44 fits within the TCP initial window.** ML-DSA-65 and ML-DSA-87 chains do not, so each full handshake over a real network may take an extra round trip. Mixed chains fit.
- **Go's session tickets grow with the certificate chain**, to about 24 KB per ClientHello with ML-DSA-65 chains. That counts against the client's initial window too.

## Not covered

- **Linux, and x86-64 in particular.** Both libraries select different assembly implementations per architecture, so the relative costs may differ substantially. Go's resumption behavior also differs on Linux (see "Session resumption"). A Linux run of the same programs is planned.
- **Real network paths.** Every connection here ran over loopback (16 KB MTU, no latency). Whether the larger flights cost round trips depends on the path's MTU, initial window and ACK behavior. These would need `tc netem` on Linux and packet captures.
- **Multi-core scaling** of the primitives, and Ghostunnel throughput with the load generator on another machine.
- **TLS 1.2.** ML-KEM and ML-DSA are TLS 1.3 only.
- **Hardware-backed keys** (PKCS#11, macOS Keychain, Windows CNG), where signing happens outside Go. See [ML-DSA in the macOS Security framework](ML‐DSA-on-macOS) for the Keychain.
- SLH-DSA, composite signatures, X448/MLKEM1024 hybrids, Encrypted Client Hello, OpenSSL 3.5 LTS, power consumption.
- Ghostunnel in client mode, where it is the TLS client and does not resume sessions.

## Reproducing

Requirements:

- a Mac with Go 1.27 or later,
- OpenSSL 3.x and 4.x (Homebrew `openssl@3` and `openssl@4`, or set `OSSL3` and `OSSL4` to their prefixes),
- Python 3,
- a checkout of Ghostunnel.

Save the files below with the directory layout given in each heading, then run:

```sh
./run-all.sh /path/to/ghostunnel
```

The script runs every phase one after another (about 1.5 hours) and writes `results/tables.md`. The scripts read OpenSSL from Homebrew's paths and the `ps` output of macOS. On Linux, `osslbench.c` and `osslhs.c` need `clock_gettime(CLOCK_MONOTONIC)` instead of `clock_gettime_nsec_np`.

<details>
<summary><code>run-all.sh</code>: runs every phase</summary>

```sh
#!/bin/sh
# run-all.sh <ghostunnel checkout>: every measurement in the report, one
# phase after another so that no two benchmarks compete for the CPU.
# Takes about 1.5 hours. Results go to results/, tables to results/tables.md.
#
# OSSL3 and OSSL4 point to OpenSSL 3.x and 4.x installation prefixes.
set -eu
W=$(cd "$(dirname "$0")" && pwd); K=$W/keys; R=$W/results
OSSL3=${OSSL3:-/opt/homebrew/opt/openssl@3}
OSSL4=${OSSL4:-/opt/homebrew/opt/openssl@4}
mkdir -p $R
cd $W

# Keys and certificates, generated with OpenSSL 4 (Go cannot write ML-DSA certificates).
command rm -rf $K && ./gen.sh $OSSL4/bin/openssl $K
go run ./cmd/sizes $K > $R/sizes.txt

# Build the harnesses.
go test -c -o gobench.test ./gobench
go build -o signdist ./cmd/signdist
go build -o goside ./cmd/goside
for v in 3 4; do
  eval P=\$OSSL$v
  cc -O2 -Wno-deprecated-declarations osslbench/osslbench.c -I$P/include -L$P/lib -lcrypto -Wl,-rpath,$P/lib -o osslbench/osslbench-$v
  cc -O2 -Wno-deprecated-declarations osslbench/osslhs.c -I$P/include -L$P/lib -lssl -lcrypto -Wl,-rpath,$P/lib -o osslbench/osslhs-$v
done

# Primitives.
PQBENCH_KEYS=$K ./gobench.test -test.run '^$' -test.bench 'KeyGen|Sign|Verify|ParsePKCS8|ParseCert|KEX' -test.count 10 > $R/go-default.txt 2>&1
PQBENCH_KEYS=$K GODEBUG=fips140=on ./gobench.test -test.run '^$' -test.bench 'Sign|Verify$|KeyGen|KEX' -test.count 6 > $R/go-fips140.txt 2>&1
cp $R/go-default.txt $R/go-keygen-sign-rerun.txt  # tables.py prefers this file for KeyGen and Sign
for v in 3 4; do
  osslbench/osslbench-$v $K -count 10 > $R/ossl$v-prims.txt 2>$R/ossl$v-prims.err
done
./signdist 3 > $R/go-sign-dist.txt 2>&1
for v in 3 4; do
  osslbench/osslbench-$v $K -dist -time 3 -filter Sign/ > $R/ossl$v-sign-dist.txt 2>&1
done

# Handshakes.
PQBENCH_KEYS=$K ./gobench.test -test.run '^$' -test.bench Handshake -test.count 6 > $R/go-handshake.txt 2>&1
for v in 3 4; do
  osslbench/osslhs-$v $K -count 6 > $R/ossl$v-handshake.txt 2>$R/ossl$v-handshake.err
done

# Interoperability.
for v in 3 4; do
  eval P=\$OSSL$v
  ./interop.sh $P/bin/openssl $K > $R/interop-ossl$v.txt 2>&1 || true
done

# Ghostunnel end-to-end.
./run-e2e.sh "$1"
python3 -I tables.py > $R/tables.md
```

</details>

<details>
<summary><code>run-e2e.sh</code>: Ghostunnel end-to-end phase</summary>

```sh
#!/bin/sh
# run-e2e.sh <ghostunnel checkout>: Ghostunnel server mode under connection load.
set -eu
W=$(cd "$(dirname "$0")" && pwd); K=$W/keys; R=$W/results
(cd "$1" && go build -o $W/ghostunnel .)
(cd $W && go build -o loadgen ./cmd/loadgen)
L="$W/loadgen -ghostunnel $W/ghostunnel -keys $K -dur 5s"
out=$R/e2e.txt; : > $out
: > $R/e2e-idle.txt
for rep in 1 2 3; do
  for c in p256 ed25519 rsa2048 mldsa44 mldsa65 mldsa87 mldsa44-p256ca mldsa65-p256ca; do
    for n in 1 32; do $L -label rep$rep -cert $c -conc $n >> $out; done
  done
  for k in x25519 secp256r1 secp384r1 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
    $L -label rep$rep -cert p256 -conc 32 -kex $k >> $out
  done
  $L -label rep$rep -cert p256 -conc 32 -godebug tlsmlkem=0 >> $out
  for c in p256 mldsa65 mldsa65-p256ca; do $L -label rep$rep -cert $c -conc 32 -resume >> $out; done
done
for c in p256 ed25519 mldsa44 mldsa65 mldsa87 mldsa65-p256ca; do
  $L -label idle -cert $c -idle 1000 >> $R/e2e-idle.txt
done
echo e2e-done
```

</details>

<details>
<summary><code>gen.sh</code>: generates keys and certificate chains</summary>

```sh
#!/bin/sh
# gen.sh <openssl binary> <out dir>: root -> intermediate -> leaf chains per algorithm.
set -eu
OSSL=$1; OUT=$2; mkdir -p "$OUT"; cd "$OUT"
keyopt() {
  case $1 in
    rsa2048) echo "-algorithm RSA -pkeyopt rsa_keygen_bits:2048";;
    rsa3072) echo "-algorithm RSA -pkeyopt rsa_keygen_bits:3072";;
    p256) echo "-algorithm EC -pkeyopt ec_paramgen_curve:P-256";;
    p384) echo "-algorithm EC -pkeyopt ec_paramgen_curve:P-384";;
    p521) echo "-algorithm EC -pkeyopt ec_paramgen_curve:P-521";;
    ed25519) echo "-algorithm ED25519";;
    mldsa44) echo "-algorithm ML-DSA-44";;
    mldsa65) echo "-algorithm ML-DSA-65";;
    mldsa87) echo "-algorithm ML-DSA-87";;
  esac
}
digest() { case $1 in rsa*|p256) echo -sha256;; p384) echo -sha384;; p521) echo -sha512;; *) echo "";; esac; }
cat > ext.cnf <<'X'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[inter]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:server.example.com,DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=URI:spiffe://example.com/client
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
X
for a in rsa2048 rsa3072 p256 p384 p521 ed25519 mldsa44 mldsa65 mldsa87; do
  for r in root inter server client; do $OSSL genpkey $(keyopt $a) -out $a-$r.key 2>/dev/null; done
  d=$(digest $a)
  $OSSL req -new -x509 -key $a-root.key $d -subj "/O=Ghostunnel Bench/CN=Root CA $a" -days 3650 \
    -extensions ca -config ext.cnf -out $a-root.crt
  sign() { # role issuer section cn
    $OSSL req -new -key $a-$1.key $d -subj "/O=Ghostunnel Bench/CN=$4" -out $a-$1.csr
    $OSSL x509 -req -in $a-$1.csr -CA $a-$2.crt -CAkey $a-$2.key $d -days 825 -set_serial 0x$($OSSL rand -hex 16) \
      -extfile ext.cnf -extensions $3 -out $a-$1.crt 2>/dev/null
    rm $a-$1.csr
  }
  sign inter root inter "Intermediate CA $a"
  sign server inter server server.example.com
  sign client inter client client
  cat $a-server.crt $a-inter.crt > $a-server-chain.crt
  cat $a-client.crt $a-inter.crt > $a-client-chain.crt
  cat $a-server.key $a-server-chain.crt > $a-server-combined.pem
  cat $a-client.key $a-client-chain.crt > $a-client-combined.pem
  $OSSL verify -CAfile $a-root.crt -untrusted $a-inter.crt $a-server.crt >/dev/null
  case $a in mldsa*) # seed-only copies: crypto/x509 does not take the seed+expanded form
    for r in server client; do $OSSL pkey -in $a-$r.key -provparam ml-dsa.output_formats=seed-only -out $a-$r-seed.key; done;;
  esac
  echo "$a ok"
done
# Mixed chains: ML-DSA leaf certificates issued by the ECDSA P-256 CAs.
for l in mldsa44 mldsa65 mldsa87; do
  a=$l-p256ca
  cp p256-root.key $a-root.key; cp p256-root.crt $a-root.crt
  cp p256-inter.key $a-inter.key; cp p256-inter.crt $a-inter.crt
  for r in server client; do
    $OSSL genpkey -algorithm $(echo $l | sed 's/mldsa/ML-DSA-/') -out $a-$r.key 2>/dev/null
    $OSSL pkey -in $a-$r.key -provparam ml-dsa.output_formats=seed-only -out $a-$r-seed.key
  done
  for r in server client; do
    cn=server.example.com; [ $r = client ] && cn=client
    $OSSL req -new -key $a-$r.key -subj "/O=Ghostunnel Bench/CN=$cn" -out $a-$r.csr
    $OSSL x509 -req -in $a-$r.csr -CA $a-inter.crt -CAkey $a-inter.key -sha256 -days 825 \
      -set_serial 0x$($OSSL rand -hex 16) -extfile ext.cnf -extensions $r -out $a-$r.crt 2>/dev/null
    rm $a-$r.csr
    cat $a-$r.crt $a-inter.crt > $a-$r-chain.crt
    cat $a-$r.key $a-$r-chain.crt > $a-$r-combined.pem
  done
  $OSSL verify -CAfile $a-root.crt -untrusted $a-inter.crt $a-server.crt >/dev/null
  echo "$a ok"
done
```

</details>

<details>
<summary><code>go.mod</code>: module file for the Go programs</summary>

```
module pqbench

go 1.27.5
```

</details>

<details>
<summary><code>cmd/sizes/main.go</code>: encoded sizes</summary>

```go
// sizes: encoded sizes of keys, signatures, certificates and key shares.
//
// Run: go run ./cmd/sizes <keys dir>
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var algs = []string{"rsa2048", "rsa3072", "p256", "p384", "p521", "ed25519", "mldsa44", "mldsa65", "mldsa87",
	"mldsa44-p256ca", "mldsa65-p256ca", "mldsa87-p256ca"}

func der(path string) []byte {
	b, err := os.ReadFile(path)
	check(err)
	blk, _ := pem.Decode(b)
	return blk.Bytes
}

func cert(dir, name string) *x509.Certificate {
	c, err := x509.ParseCertificate(der(filepath.Join(dir, name)))
	check(err)
	return c
}

// rawPub returns the raw public key encoding (the SPKI BIT STRING content).
func rawPub(c *x509.Certificate) int {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return k.Size() // modulus only; the BIT STRING also has the exponent
	case *ecdsa.PublicKey:
		b, _ := k.Bytes()
		return len(b)
	case ed25519.PublicKey:
		return len(k)
	case *mldsa.PublicKey:
		return len(k.Bytes())
	}
	return -1
}

// seedOnly returns the size of a seed-only PKCS#8 key as Go marshals it.
func goPKCS8(a string) int {
	a = strings.TrimSuffix(a, "-p256ca")
	var k any
	var err error
	switch a {
	case "rsa2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case "mldsa44":
		k, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		k, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		k, err = mldsa.GenerateKey(mldsa.MLDSA87())
	}
	check(err)
	b, err := x509.MarshalPKCS8PrivateKey(k)
	check(err)
	return len(b)
}

func main() {
	dir := os.Args[1]
	fmt.Println("## signature algorithms")
	fmt.Println("alg\traw_pub\tspki\tsig_in_leaf\tpkcs8_openssl\tpkcs8_go\tleaf\tinter\troot\tleaf+inter")
	for _, a := range algs {
		leaf, inter, root := cert(dir, a+"-server.crt"), cert(dir, a+"-inter.crt"), cert(dir, a+"-root.crt")
		key := der(filepath.Join(dir, a+"-server.key"))
		fmt.Printf("%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", a, rawPub(leaf), len(leaf.RawSubjectPublicKeyInfo),
			len(leaf.Signature), len(key), goPKCS8(a), len(leaf.Raw), len(inter.Raw), len(root.Raw), len(leaf.Raw)+len(inter.Raw))
	}

	// ECDSA signature sizes vary (DER INTEGERs); sample them.
	fmt.Println("\n## ECDSA signature size distribution over 10000 signatures (min/mean/max)")
	h := sha256.Sum256([]byte("x"))
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, _ := ecdsa.GenerateKey(c, rand.Reader)
		mn, mx, sum := 1<<30, 0, 0
		for i := 0; i < 10000; i++ {
			s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
			mn, mx, sum = min(mn, len(s)), max(mx, len(s)), sum+len(s)
		}
		fmt.Printf("%s\t%d\t%.1f\t%d\n", c.Params().Name, mn, float64(sum)/10000, mx)
	}

	fmt.Println("\n## key exchange shares (bytes on the wire, key_share entry payload)")
	fmt.Println("group\tclient_share\tserver_share")
	x := func(c ecdh.Curve) (int, int) {
		k, _ := c.GenerateKey(rand.Reader)
		n := len(k.PublicKey().Bytes())
		return n, n
	}
	k768, _ := mlkem.GenerateKey768()
	_, ct768 := k768.EncapsulationKey().Encapsulate()
	k1024, _ := mlkem.GenerateKey1024()
	_, ct1024 := k1024.EncapsulationKey().Encapsulate()
	ek768, ek1024 := len(k768.EncapsulationKey().Bytes()), len(k1024.EncapsulationKey().Bytes())
	xc, _ := x(ecdh.X25519())
	p256c, _ := x(ecdh.P256())
	p384c, _ := x(ecdh.P384())
	p521c, _ := x(ecdh.P521())
	k512 := 800 // crypto/mlkem has no ML-KEM-512 (not a TLS group in Go); FIPS 203 sizes
	rows := [][3]any{
		{"x25519", xc, xc}, {"secp256r1", p256c, p256c}, {"secp384r1", p384c, p384c}, {"secp521r1", p521c, p521c},
		{"MLKEM512 (FIPS 203, OpenSSL only)", k512, 768},
		{"MLKEM768", ek768, len(ct768)}, {"MLKEM1024", ek1024, len(ct1024)},
		{"X25519MLKEM768", ek768 + xc, len(ct768) + xc},
		{"SecP256r1MLKEM768", p256c + ek768, p256c + len(ct768)},
		{"SecP384r1MLKEM1024", p384c + ek1024, p384c + len(ct1024)},
	}
	for _, r := range rows {
		fmt.Printf("%s\t%d\t%d\n", r[0], r[1], r[2])
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
```

</details>

<details>
<summary><code>gobench/prims_test.go</code>: Go primitive benchmarks</summary>

```go
// Primitive benchmarks for Go's crypto packages, shaped like TLS 1.3 use.
//
// Run: PQBENCH_KEYS=<keys dir> go test -run '^$' -bench . -count 10 ./gobench
package gobench

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

var Algs = []string{"rsa2048", "rsa3072", "p256", "p384", "p521", "ed25519", "mldsa44", "mldsa65", "mldsa87"}

// tlsSigned is the TLS 1.3 CertificateVerify content for a SHA-256 transcript:
// 64 spaces, the context string, a zero byte and the transcript hash (130 bytes).
var tlsSigned = func() []byte {
	b := make([]byte, 0, 130)
	for range 64 {
		b = append(b, 0x20)
	}
	b = append(b, "TLS 1.3, server CertificateVerify"...)
	b = append(b, 0)
	h := sha256.Sum256([]byte("transcript"))
	return append(b, h[:]...)
}()

func GenKey(a string) (crypto.Signer, error) {
	switch a {
	case "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case "mldsa44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	panic(a)
}

// Sign signs msg the way crypto/tls does for the TLS 1.3 scheme of the key:
// rsa_pss_rsae_sha256, ecdsa_secpXXX_shaYYY, ed25519 or mldsaXX.
func Sign(k crypto.Signer, msg []byte) ([]byte, error) {
	switch key := k.(type) {
	case *rsa.PrivateKey:
		h := sha256.Sum256(msg)
		return rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case *ecdsa.PrivateKey:
		return ecdsa.SignASN1(rand.Reader, key, ecdsaHash(key.Curve, msg))
	case ed25519.PrivateKey:
		return ed25519.Sign(key, msg), nil
	case *mldsa.PrivateKey:
		return key.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	panic("unknown key")
}

func Verify(pub crypto.PublicKey, msg, sig []byte) bool {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		return rsa.VerifyPSS(key, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, ecdsaHash(key.Curve, msg), sig)
	case ed25519.PublicKey:
		return ed25519.Verify(key, msg, sig)
	case *mldsa.PublicKey:
		return mldsa.Verify(key, msg, sig, nil) == nil
	}
	panic("unknown key")
}

func ecdsaHash(c elliptic.Curve, msg []byte) []byte {
	switch c {
	case elliptic.P384():
		h := sha512.Sum384(msg)
		return h[:]
	case elliptic.P521():
		h := sha512.Sum512(msg)
		return h[:]
	}
	h := sha256.Sum256(msg)
	return h[:]
}

func BenchmarkKeyGen(b *testing.B) {
	for _, a := range Algs {
		b.Run(a, func(b *testing.B) {
			for b.Loop() {
				if _, err := GenKey(a); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSign(b *testing.B) {
	for _, a := range Algs {
		k, _ := GenKey(a)
		b.Run(a, func(b *testing.B) {
			for b.Loop() {
				if _, err := Sign(k, tlsSigned); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, a := range Algs {
		k, _ := GenKey(a)
		sig, _ := Sign(k, tlsSigned)
		b.Run(a, func(b *testing.B) {
			for b.Loop() {
				if !Verify(k.Public(), tlsSigned, sig) {
					b.Fatal("bad signature")
				}
			}
		})
	}
}

// BenchmarkParsePKCS8 measures loading a private key as Ghostunnel does at
// startup and on every reload. Go encodes ML-DSA keys as a 32-byte seed, so
// this includes expanding the seed into the full key.
func BenchmarkParsePKCS8(b *testing.B) {
	for _, a := range Algs {
		k, _ := GenKey(a)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		b.Run(a, func(b *testing.B) {
			for b.Loop() {
				if _, err := x509.ParsePKCS8PrivateKey(der); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func readCert(b *testing.B, path string) *x509.Certificate {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		b.Skip("set PQBENCH_KEYS to the gen.sh output directory")
	}
	blk, _ := pem.Decode(pemBytes)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		b.Fatal(err)
	}
	return c
}

// BenchmarkVerifyChain measures x509 path building and verification of a
// leaf -> intermediate -> root chain (two signature checks).
func BenchmarkVerifyChain(b *testing.B) {
	dir := os.Getenv("PQBENCH_KEYS")
	for _, a := range Algs {
		b.Run(a, func(b *testing.B) {
			leaf := readCert(b, filepath.Join(dir, a+"-server.crt"))
			roots, inters := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(readCert(b, filepath.Join(dir, a+"-root.crt")))
			inters.AddCert(readCert(b, filepath.Join(dir, a+"-inter.crt")))
			opts := x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "server.example.com"}
			for b.Loop() {
				if _, err := leaf.Verify(opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkParseCert measures parsing one DER certificate.
func BenchmarkParseCert(b *testing.B) {
	dir := os.Getenv("PQBENCH_KEYS")
	for _, a := range Algs {
		b.Run(a, func(b *testing.B) {
			raw := readCert(b, filepath.Join(dir, a+"-server.crt")).Raw
			for b.Loop() {
				if _, err := x509.ParseCertificate(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Key exchange, split into the three steps of a TLS 1.3 handshake:
// client key share generation, server response (encapsulate/ECDH), and
// client completion (decapsulate/ECDH).
type kex interface {
	clientShare() (state any, share []byte)
	server(share []byte) (reply []byte)
	clientFinish(state any, reply []byte)
}

type ecdhKex struct{ c ecdh.Curve }

func (e ecdhKex) clientShare() (any, []byte) {
	k, _ := e.c.GenerateKey(rand.Reader)
	return k, k.PublicKey().Bytes()
}
func (e ecdhKex) server(share []byte) []byte {
	k, _ := e.c.GenerateKey(rand.Reader)
	p, err := e.c.NewPublicKey(share)
	if err != nil {
		panic(err)
	}
	if _, err := k.ECDH(p); err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}
func (e ecdhKex) clientFinish(state any, reply []byte) {
	p, err := e.c.NewPublicKey(reply)
	if err != nil {
		panic(err)
	}
	if _, err := state.(*ecdh.PrivateKey).ECDH(p); err != nil {
		panic(err)
	}
}

type mlkem768 struct{}

func (mlkem768) clientShare() (any, []byte) {
	k, _ := mlkem.GenerateKey768()
	return k, k.EncapsulationKey().Bytes()
}
func (mlkem768) server(share []byte) []byte {
	ek, err := mlkem.NewEncapsulationKey768(share)
	if err != nil {
		panic(err)
	}
	_, ct := ek.Encapsulate()
	return ct
}
func (mlkem768) clientFinish(state any, reply []byte) {
	if _, err := state.(*mlkem.DecapsulationKey768).Decapsulate(reply); err != nil {
		panic(err)
	}
}

type mlkem1024 struct{}

func (mlkem1024) clientShare() (any, []byte) {
	k, _ := mlkem.GenerateKey1024()
	return k, k.EncapsulationKey().Bytes()
}
func (mlkem1024) server(share []byte) []byte {
	ek, err := mlkem.NewEncapsulationKey1024(share)
	if err != nil {
		panic(err)
	}
	_, ct := ek.Encapsulate()
	return ct
}
func (mlkem1024) clientFinish(state any, reply []byte) {
	if _, err := state.(*mlkem.DecapsulationKey1024).Decapsulate(reply); err != nil {
		panic(err)
	}
}

// hybrid concatenates two exchanges (ordering on the wire does not matter here).
type hybrid struct {
	a, b kex
	alen int // length of a's client share
	arep int // length of a's server reply
}

func (h hybrid) clientShare() (any, []byte) {
	sa, a := h.a.clientShare()
	sb, b := h.b.clientShare()
	return [2]any{sa, sb}, append(a, b...)
}
func (h hybrid) server(share []byte) []byte {
	return append(h.a.server(share[:h.alen]), h.b.server(share[h.alen:])...)
}
func (h hybrid) clientFinish(state any, reply []byte) {
	s := state.([2]any)
	h.a.clientFinish(s[0], reply[:h.arep])
	h.b.clientFinish(s[1], reply[h.arep:])
}

var Groups = []struct {
	Name string
	K    kex
}{
	{"x25519", ecdhKex{ecdh.X25519()}},
	{"secp256r1", ecdhKex{ecdh.P256()}},
	{"secp384r1", ecdhKex{ecdh.P384()}},
	{"secp521r1", ecdhKex{ecdh.P521()}},
	{"MLKEM768", mlkem768{}},
	{"MLKEM1024", mlkem1024{}},
	{"X25519MLKEM768", hybrid{mlkem768{}, ecdhKex{ecdh.X25519()}, 1184, 1088}},
	{"SecP256r1MLKEM768", hybrid{ecdhKex{ecdh.P256()}, mlkem768{}, 65, 65}},
	{"SecP384r1MLKEM1024", hybrid{ecdhKex{ecdh.P384()}, mlkem1024{}, 97, 97}},
}

func BenchmarkKEX(b *testing.B) {
	for _, g := range Groups {
		b.Run(g.Name+"/client-share", func(b *testing.B) {
			for b.Loop() {
				g.K.clientShare()
			}
		})
		_, share := g.K.clientShare()
		b.Run(g.Name+"/server", func(b *testing.B) {
			for b.Loop() {
				g.K.server(share)
			}
		})
		b.Run(g.Name+"/client-finish", func(b *testing.B) {
			// clientFinish needs a fresh (state, reply) pair, but reusing
			// one is fine: decapsulation and ECDH are not stateful.
			st, sh := g.K.clientShare()
			reply := g.K.server(sh)
			for b.Loop() {
				g.K.clientFinish(st, reply)
			}
		})
	}
}
```

</details>

<details>
<summary><code>gobench/handshake_test.go</code>: Go handshake benchmarks</summary>

```go
// TLS 1.3 handshake benchmarks for crypto/tls, client and server in one
// process over an in-memory buffered pipe. One op is one complete handshake, so ns/op is the
// client's and the server's work together (plus goroutine handoffs).
//
// Extra metrics per handshake:
//
//	c2s-B, s2c-B  TLS record bytes in each direction
//	flight1-B     bytes the server writes before it reads the client's
//	              second flight (ServerHello ... Finished)
//	hrr           1 if a HelloRetryRequest was needed
package gobench

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type countConn struct {
	net.Conn
	mu                  sync.Mutex
	written, flight1    int
	reads, wroteSince   int
	inFlight1, flight1D bool
}

func (c *countConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.written += len(b)
	if c.reads == 1 && !c.flight1D {
		c.flight1 += len(b)
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	// reads counts read phases: the server's first phase is the ClientHello,
	// and any read after it has written something ends flight 1.
	if c.reads == 0 {
		c.reads = 1
	} else if c.flight1 > 0 {
		c.flight1D = true
	}
	c.mu.Unlock()
	return n, err
}

var GroupIDs = map[string]tls.CurveID{
	"x25519": tls.X25519, "secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384,
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "MLKEM1024": tls.MLKEM1024,
}

type hsCase struct {
	kex, cert    string
	mtls, resume bool
}

func (c hsCase) name() string {
	m, r := 0, 0
	if c.mtls {
		m = 1
	}
	if c.resume {
		r = 1
	}
	return fmt.Sprintf("kex=%s/cert=%s/mtls=%d/resume=%d", c.kex, c.cert, m, r)
}

func HandshakeCases() []hsCase {
	var cs []hsCase
	for _, k := range []string{"default", "x25519", "secp256r1", "secp384r1", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"} {
		for _, c := range []string{"p256", "mldsa65"} {
			cs = append(cs, hsCase{kex: k, cert: c})
		}
	}
	for _, c := range []string{"rsa2048", "p256", "p384", "ed25519", "mldsa44", "mldsa65", "mldsa87", "mldsa44-p256ca", "mldsa65-p256ca", "mldsa87-p256ca"} {
		cs = append(cs, hsCase{kex: "default", cert: c, mtls: true})
		if c != "p256" && c != "mldsa65" {
			cs = append(cs, hsCase{kex: "default", cert: c})
		}
	}
	for _, c := range []string{"p256", "mldsa65"} {
		cs = append(cs, hsCase{kex: "default", cert: c, mtls: true, resume: true})
	}
	return cs
}

func Configs(dir string, c hsCase) (*tls.Config, *tls.Config, error) {
	srv, err := tls.LoadX509KeyPair(filepath.Join(dir, c.cert+"-server-chain.crt"), keyFile(dir, c.cert, "server"))
	if err != nil {
		return nil, nil, err
	}
	cli, err := tls.LoadX509KeyPair(filepath.Join(dir, c.cert+"-client-chain.crt"), keyFile(dir, c.cert, "client"))
	if err != nil {
		return nil, nil, err
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, c.cert+"-root.crt"))
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rootPEM)
	sc := &tls.Config{Certificates: []tls.Certificate{srv}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: !c.resume}
	cc := &tls.Config{RootCAs: pool, ServerName: "server.example.com", MinVersion: tls.VersionTLS13}
	if c.mtls {
		sc.ClientAuth, sc.ClientCAs = tls.RequireAndVerifyClientCert, pool
		cc.Certificates = []tls.Certificate{cli}
	}
	if c.resume {
		cc.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	}
	if c.kex != "default" {
		cc.CurvePreferences = []tls.CurveID{GroupIDs[c.kex]}
		if c.kex == "MLKEM1024" { // not enabled by default on the server
			sc.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
		}
	}
	return sc, cc, nil
}

type hsResult struct {
	c2s, s2c, flight1 int
	state             tls.ConnectionState
}

func Handshake(sc, cc *tls.Config) (hsResult, error) {
	a, b := bufPipe()
	ca, sb := &countConn{Conn: a}, &countConn{Conn: b}
	client, server := tls.Client(ca, cc), tls.Server(sb, sc)
	errc := make(chan error, 1)
	go func() {
		// After the handshake the server sends one byte of application
		// data. The client reads it, which also makes it process any
		// NewSessionTicket message sent before it.
		err := server.Handshake()
		if err == nil {
			_, err = server.Write([]byte{1})
		}
		errc <- err
	}()
	err := client.Handshake()
	if err == nil {
		_, err = client.Read(make([]byte, 1))
	}
	st := client.ConnectionState()
	serr := <-errc
	// Close the pipe, not the TLS connections: tls.Conn.Close would send
	// close_notify, which no benchmark needs.
	a.Close()
	b.Close()
	if err == nil {
		err = serr
	}
	return hsResult{ca.written, sb.written, sb.flight1, st}, err
}

func BenchmarkHandshake(b *testing.B) {
	dir := os.Getenv("PQBENCH_KEYS")
	if dir == "" {
		b.Skip("set PQBENCH_KEYS")
	}
	for _, c := range HandshakeCases() {
		b.Run(c.name(), func(b *testing.B) {
			sc, cc, err := Configs(dir, c)
			if err != nil {
				b.Fatal(err)
			}
			var r hsResult
			if c.resume { // prime the session cache
				if r, err = Handshake(sc, cc); err != nil {
					b.Fatal(err)
				}
			}
			for b.Loop() {
				if r, err = Handshake(sc, cc); err != nil {
					b.Fatal(err)
				}
				if c.resume && !r.state.DidResume {
					b.Fatal("did not resume")
				}
			}
			hrr := 0.0
			if r.state.HelloRetryRequest {
				hrr = 1
			}
			b.ReportMetric(float64(r.c2s), "c2s-B")
			b.ReportMetric(float64(r.s2c), "s2c-B")
			b.ReportMetric(float64(r.flight1), "flight1-B")
			b.ReportMetric(hrr, "hrr")
		})
	}
}

// keyFile returns the seed-only copy of an ML-DSA key (crypto/x509 does not
// parse OpenSSL's default seed+expanded encoding), else the key itself.
func keyFile(dir, cert, role string) string {
	if strings.HasPrefix(cert, "mldsa") {
		return filepath.Join(dir, cert+"-"+role+"-seed.key")
	}
	return filepath.Join(dir, cert+"-"+role+".key")
}
```

</details>

<details>
<summary><code>gobench/pipe_test.go</code>: buffered in-memory pipe for the handshake benchmarks</summary>

```go
package gobench

import (
	"bytes"
	"io"
	"net"
	"sync"
	"time"
)

// bufPipe is an in-memory, buffered net.Conn pair. Unlike net.Pipe, writes
// never block, so both TLS peers can write a flight at the same time.
type halfPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newHalf() *halfPipe {
	h := &halfPipe{}
	h.cond = sync.NewCond(&h.mu)
	return h
}

type pipeEnd struct {
	r, w *halfPipe
}

func bufPipe() (net.Conn, net.Conn) {
	a, b := newHalf(), newHalf()
	return &pipeEnd{r: a, w: b}, &pipeEnd{r: b, w: a}
}

func (p *pipeEnd) Read(b []byte) (int, error) {
	h := p.r
	h.mu.Lock()
	defer h.mu.Unlock()
	for h.buf.Len() == 0 && !h.closed {
		h.cond.Wait()
	}
	if h.buf.Len() == 0 {
		return 0, io.EOF
	}
	return h.buf.Read(b)
}

func (p *pipeEnd) Write(b []byte) (int, error) {
	h := p.w
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, io.ErrClosedPipe
	}
	h.buf.Write(b)
	h.cond.Broadcast()
	return len(b), nil
}

func (p *pipeEnd) Close() error {
	for _, h := range []*halfPipe{p.r, p.w} {
		h.mu.Lock()
		h.closed = true
		h.cond.Broadcast()
		h.mu.Unlock()
	}
	return nil
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

func (p *pipeEnd) LocalAddr() net.Addr                { return pipeAddr{} }
func (p *pipeEnd) RemoteAddr() net.Addr               { return pipeAddr{} }
func (p *pipeEnd) SetDeadline(t time.Time) error      { return nil }
func (p *pipeEnd) SetReadDeadline(t time.Time) error  { return nil }
func (p *pipeEnd) SetWriteDeadline(t time.Time) error { return nil }
```

</details>

<details>
<summary><code>cmd/signdist/main.go</code>: Go signing latency distribution</summary>

```go
// signdist: per-signature latency distribution for Go's signers, in the same
// output format as osslbench -dist. ML-DSA signing loops until a candidate
// signature passes its rejection checks, so its latency varies per call.
//
// Run: go run ./cmd/signdist [seconds per algorithm]
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"
)

func main() {
	secs := 3.0
	if len(os.Args) > 1 {
		secs, _ = strconv.ParseFloat(os.Args[1], 64)
	}
	msg := make([]byte, 130) // same length as the TLS 1.3 CertificateVerify content
	h256, h384, h512 := sha256.Sum256(msg), sha512.Sum384(msg), sha512.Sum512(msg)
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	r3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	m44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	m65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	m87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
	cases := []struct {
		name string
		f    func()
	}{
		{"rsa2048", func() { rsa.SignPSS(rand.Reader, r2048, crypto.SHA256, h256[:], pss) }},
		{"rsa3072", func() { rsa.SignPSS(rand.Reader, r3072, crypto.SHA256, h256[:], pss) }},
		{"p256", func() { ecdsa.SignASN1(rand.Reader, p256, h256[:]) }},
		{"p384", func() { ecdsa.SignASN1(rand.Reader, p384, h384[:]) }},
		{"p521", func() { ecdsa.SignASN1(rand.Reader, p521, h512[:]) }},
		{"ed25519", func() { ed25519.Sign(ed, msg) }},
		{"mldsa44", func() { m44.Sign(rand.Reader, msg, crypto.Hash(0)) }},
		{"mldsa65", func() { m65.Sign(rand.Reader, msg, crypto.Hash(0)) }},
		{"mldsa87", func() { m87.Sign(rand.Reader, msg, crypto.Hash(0)) }},
	}
	for _, c := range cases {
		warm := time.Now().Add(time.Duration(secs * 0.1 * float64(time.Second)))
		for time.Now().Before(warm) {
			c.f()
		}
		var lat []int64
		stop := time.Now().Add(time.Duration(secs * float64(time.Second)))
		t := time.Now()
		for t.Before(stop) {
			c.f()
			t2 := time.Now()
			lat = append(lat, t2.Sub(t).Nanoseconds())
			t = t2
		}
		slices.Sort(lat)
		n := len(lat)
		fmt.Printf("Sign/%s\tn=%d\tp50=%d\tp90=%d\tp99=%d\tp99.9=%d\tmax=%d\n", c.name, n,
			lat[n/2], lat[n*9/10], lat[n*99/100], lat[n*999/1000], lat[n-1])
	}
}
```

</details>

<details>
<summary><code>osslbench/osslbench.c</code>: OpenSSL primitive benchmarks</summary>

```c
/*
 * osslbench.c: OpenSSL primitive benchmarks, shaped like TLS 1.3 use and
 * matching gobench/prims_test.go operation for operation.
 *
 * Every operation goes through the same EVP calls libssl makes, including
 * creating and freeing the EVP contexts, because libssl does that per
 * handshake too.
 *
 * Output is in Go benchmark format, so benchstat reads it:
 *   BenchmarkSign/mldsa65  <iterations>  <ns/op> ns/op
 * With -dist, it prints per-operation latency percentiles instead.
 *
 * Build: cc -O2 osslbench.c -I$PREFIX/include -L$PREFIX/lib -lcrypto -o osslbench
 * Run:   ./osslbench <keys dir> [-count N] [-time seconds] [-filter substr] [-dist]
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *keysdir;
static double runtime_s = 1.0;
static int count = 1, dist = 0;
static const char *filter = NULL;

static uint64_t now_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }

static void die(const char *what) {
    fprintf(stderr, "error: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}
#define CHECK(x) do { if (!(x)) die(#x); } while (0)

/* ---- algorithm tables ---- */
typedef struct { const char *name, *keytype, *md; int bits; const char *curve; } sigalg;
static const sigalg SIGS[] = {
    {"rsa2048", "RSA", "SHA256", 2048, NULL}, {"rsa3072", "RSA", "SHA256", 3072, NULL},
    {"p256", "EC", "SHA256", 0, "P-256"},     {"p384", "EC", "SHA384", 0, "P-384"},
    {"p521", "EC", "SHA512", 0, "P-521"},     {"ed25519", "ED25519", NULL, 0, NULL},
    {"mldsa44", "ML-DSA-44", NULL, 0, NULL},  {"mldsa65", "ML-DSA-65", NULL, 0, NULL},
    {"mldsa87", "ML-DSA-87", NULL, 0, NULL},
};
#define NSIGS (sizeof(SIGS) / sizeof(SIGS[0]))

typedef struct { const char *name, *keytype; const char *curve; int kem; } group;
static const group GROUPS[] = {
    {"x25519", "X25519", NULL, 0},         {"secp256r1", "EC", "P-256", 0},
    {"secp384r1", "EC", "P-384", 0},       {"secp521r1", "EC", "P-521", 0},
    {"MLKEM512", "ML-KEM-512", NULL, 1},   {"MLKEM768", "ML-KEM-768", NULL, 1},
    {"MLKEM1024", "ML-KEM-1024", NULL, 1}, {"X25519MLKEM768", "X25519MLKEM768", NULL, 1},
    {"SecP256r1MLKEM768", "SecP256r1MLKEM768", NULL, 1},
    {"SecP384r1MLKEM1024", "SecP384r1MLKEM1024", NULL, 1},
};
#define NGROUPS (sizeof(GROUPS) / sizeof(GROUPS[0]))

/* ---- TLS 1.3 CertificateVerify content (same bytes as the Go benchmark) ---- */
static unsigned char tbs[130];
static void init_tbs(void) {
    memset(tbs, 0x20, 64);
    memcpy(tbs + 64, "TLS 1.3, server CertificateVerify", 33);
    tbs[97] = 0;
    unsigned int n = 32;
    CHECK(EVP_Digest("transcript", 10, tbs + 98, &n, EVP_sha256(), NULL));
}

/* ---- harness ---- */
typedef void (*opfn)(void *arg);
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void bench(const char *name, opfn fn, void *arg) {
    if (filter && !strstr(name, filter)) return;
    /* warm up for 10% of the run time */
    uint64_t end = now_ns() + (uint64_t)(runtime_s * 1e8);
    while (now_ns() < end) fn(arg);
    for (int r = 0; r < count; r++) {
        size_t cap = 1 << 16, n = 0;
        uint64_t *lat = dist ? malloc(cap * sizeof(uint64_t)) : NULL;
        uint64_t start = now_ns(), stop = start + (uint64_t)(runtime_s * 1e9), t = start;
        while (t < stop) {
            fn(arg);
            uint64_t t2 = now_ns();
            if (dist) {
                if (n == cap) lat = realloc(lat, (cap *= 2) * sizeof(uint64_t));
                lat[n] = t2 - t;
            }
            n++;
            t = t2;
        }
        if (dist) {
            qsort(lat, n, sizeof(uint64_t), cmp_u64);
            printf("%s\tn=%zu\tp50=%llu\tp90=%llu\tp99=%llu\tp99.9=%llu\tmax=%llu\n", name, n,
                   (unsigned long long)lat[n / 2], (unsigned long long)lat[n * 9 / 10],
                   (unsigned long long)lat[n * 99 / 100], (unsigned long long)lat[n * 999 / 1000],
                   (unsigned long long)lat[n - 1]);
            free(lat);
        } else {
            printf("Benchmark%s\t%zu\t%.1f ns/op\n", name, n, (double)(t - start) / n);
        }
        fflush(stdout);
    }
}

/* ---- signature operations ---- */
static EVP_PKEY *genkey(const sigalg *a) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, a->keytype, NULL);
    EVP_PKEY *k = NULL;
    CHECK(c && EVP_PKEY_keygen_init(c) > 0);
    if (a->bits) CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(c, a->bits) > 0);
    if (a->curve) CHECK(EVP_PKEY_CTX_set_group_name(c, a->curve) > 0);
    CHECK(EVP_PKEY_generate(c, &k) > 0);
    EVP_PKEY_CTX_free(c);
    return k;
}

typedef struct { const sigalg *a; EVP_PKEY *k; unsigned char sig[8192]; size_t siglen; } sigctx;

static void op_keygen(void *arg) { EVP_PKEY_free(genkey(((sigctx *)arg)->a)); }

static void setup_pss(EVP_PKEY_CTX *pc, const sigalg *a) {
    if (strcmp(a->keytype, "RSA") == 0) {
        CHECK(EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) > 0);
        CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, RSA_PSS_SALTLEN_DIGEST) > 0);
    }
}

static void op_sign(void *arg) {
    sigctx *s = arg;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    CHECK(EVP_DigestSignInit_ex(m, &pc, s->a->md, NULL, NULL, s->k, NULL) > 0);
    setup_pss(pc, s->a);
    s->siglen = sizeof(s->sig);
    CHECK(EVP_DigestSign(m, s->sig, &s->siglen, tbs, sizeof(tbs)) > 0);
    EVP_MD_CTX_free(m);
}

static void op_verify(void *arg) {
    sigctx *s = arg;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    CHECK(EVP_DigestVerifyInit_ex(m, &pc, s->a->md, NULL, NULL, s->k, NULL) > 0);
    setup_pss(pc, s->a);
    CHECK(EVP_DigestVerify(m, s->sig, s->siglen, tbs, sizeof(tbs)) == 1);
    EVP_MD_CTX_free(m);
}

/* ---- key and certificate loading ---- */
typedef struct { unsigned char *der; long len; } blob;
static blob read_pem_der(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) die(path);
    char *name = NULL, *hdr = NULL;
    blob b = {0};
    CHECK(PEM_read(f, &name, &hdr, &b.der, &b.len));
    OPENSSL_free(name); OPENSSL_free(hdr);
    fclose(f);
    return b;
}
static void op_parse_pkcs8(void *arg) {
    blob *b = arg;
    const unsigned char *p = b->der;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, b->len);
    CHECK(k);
    EVP_PKEY_free(k);
}
static void op_parse_cert(void *arg) {
    blob *b = arg;
    const unsigned char *p = b->der;
    X509 *x = d2i_X509(NULL, &p, b->len);
    CHECK(x);
    X509_free(x);
}

typedef struct { X509 *leaf; STACK_OF(X509) *inters; X509_STORE *store; } chainctx;
static X509 *load_cert(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) die(path);
    X509 *x = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    CHECK(x);
    return x;
}
/* Verifies the leaf against the intermediate and the root, with the same
 * already-parsed certificates every time, as Go's Verify benchmark does. */
static void op_verify_chain(void *arg) {
    chainctx *c = arg;
    X509_STORE_CTX *x = X509_STORE_CTX_new();
    CHECK(X509_STORE_CTX_init(x, c->store, c->leaf, c->inters));
    X509_VERIFY_PARAM *vp = X509_STORE_CTX_get0_param(x);
    X509_VERIFY_PARAM_set1_host(vp, "server.example.com", 0);
    X509_VERIFY_PARAM_set_purpose(vp, X509_PURPOSE_SSL_SERVER);
    CHECK(X509_verify_cert(x) == 1);
    X509_STORE_CTX_free(x);
}

/* ---- key exchange ---- */
typedef struct {
    const group *g;
    unsigned char *share; size_t sharelen;  /* client share */
    unsigned char *reply; size_t replylen;  /* server reply */
    EVP_PKEY *client;                       /* client private key */
} kexctx;

static EVP_PKEY *group_keygen(const group *g) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, g->keytype, NULL);
    EVP_PKEY *k = NULL;
    CHECK(c && EVP_PKEY_keygen_init(c) > 0);
    if (g->curve) CHECK(EVP_PKEY_CTX_set_group_name(c, g->curve) > 0);
    CHECK(EVP_PKEY_generate(c, &k) > 0);
    EVP_PKEY_CTX_free(c);
    return k;
}

/* A peer key from its encoded form. Like libssl's ssl_generate_param_group,
 * start from an empty key of the group's type (paramgen), then set the
 * encoded public key. Key types without paramgen get the key through
 * EVP_PKEY_fromdata instead. */
static EVP_PKEY *peer_from(const group *g, const unsigned char *enc, size_t len) {
    EVP_PKEY *p = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, g->keytype, NULL);
    CHECK(c);
    if (EVP_PKEY_paramgen_init(c) > 0 && (!g->curve || EVP_PKEY_CTX_set_group_name(c, g->curve) > 0) &&
        EVP_PKEY_paramgen(c, &p) > 0) {
        CHECK(EVP_PKEY_set1_encoded_public_key(p, enc, len) > 0);
    } else {
        ERR_clear_error();
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, (void *)enc, len),
            OSSL_PARAM_construct_end()};
        CHECK(EVP_PKEY_fromdata_init(c) > 0 && EVP_PKEY_fromdata(c, &p, EVP_PKEY_PUBLIC_KEY, params) > 0);
    }
    EVP_PKEY_CTX_free(c);
    return p;
}

static unsigned char *derive(EVP_PKEY *priv, EVP_PKEY *peer, size_t *len) {
    EVP_PKEY_CTX *d = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    CHECK(d && EVP_PKEY_derive_init(d) > 0 && EVP_PKEY_derive_set_peer(d, peer) > 0);
    CHECK(EVP_PKEY_derive(d, NULL, len) > 0);
    unsigned char *s = OPENSSL_malloc(*len);
    CHECK(EVP_PKEY_derive(d, s, len) > 0);
    EVP_PKEY_CTX_free(d);
    return s;
}

static void op_client_share(void *arg) {
    kexctx *k = arg;
    EVP_PKEY *p = group_keygen(k->g);
    unsigned char *enc = NULL;
    CHECK(EVP_PKEY_get1_encoded_public_key(p, &enc) > 0);
    OPENSSL_free(enc);
    EVP_PKEY_free(p);
}

static void op_server(void *arg) {
    kexctx *k = arg;
    EVP_PKEY *peer = peer_from(k->g, k->share, k->sharelen);
    if (k->g->kem) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
        size_t ctlen = 0, sslen = 0;
        CHECK(c && EVP_PKEY_encapsulate_init(c, NULL) > 0);
        CHECK(EVP_PKEY_encapsulate(c, NULL, &ctlen, NULL, &sslen) > 0);
        unsigned char *ct = OPENSSL_malloc(ctlen), *ss = OPENSSL_malloc(sslen);
        CHECK(EVP_PKEY_encapsulate(c, ct, &ctlen, ss, &sslen) > 0);
        if (!k->reply) { k->reply = ct; k->replylen = ctlen; } else OPENSSL_free(ct);
        OPENSSL_clear_free(ss, sslen);
        EVP_PKEY_CTX_free(c);
    } else {
        EVP_PKEY *mine = group_keygen(k->g);
        size_t n;
        OPENSSL_clear_free(derive(mine, peer, &n), n);
        unsigned char *enc = NULL;
        size_t el = EVP_PKEY_get1_encoded_public_key(mine, &enc);
        CHECK(el > 0);
        if (!k->reply) { k->reply = enc; k->replylen = el; } else OPENSSL_free(enc);
        EVP_PKEY_free(mine);
    }
    EVP_PKEY_free(peer);
}

static void op_client_finish(void *arg) {
    kexctx *k = arg;
    if (k->g->kem) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k->client, NULL);
        size_t sslen = 0;
        CHECK(c && EVP_PKEY_decapsulate_init(c, NULL) > 0);
        CHECK(EVP_PKEY_decapsulate(c, NULL, &sslen, k->reply, k->replylen) > 0);
        unsigned char *ss = OPENSSL_malloc(sslen);
        CHECK(EVP_PKEY_decapsulate(c, ss, &sslen, k->reply, k->replylen) > 0);
        OPENSSL_clear_free(ss, sslen);
        EVP_PKEY_CTX_free(c);
    } else {
        EVP_PKEY *peer = peer_from(k->g, k->reply, k->replylen);
        size_t n;
        OPENSSL_clear_free(derive(k->client, peer, &n), n);
        EVP_PKEY_free(peer);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <keys dir> [-count N] [-time s] [-filter s] [-dist]\n", argv[0]); return 2; }
    keysdir = argv[1];
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "-count")) count = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-time")) runtime_s = atof(argv[++i]);
        else if (!strcmp(argv[i], "-filter")) filter = argv[++i];
        else if (!strcmp(argv[i], "-dist")) dist = 1;
    }
    init_tbs();
    printf("# %s (headers %s)\n", OpenSSL_version(OPENSSL_VERSION), OPENSSL_VERSION_TEXT);
    printf("goos: darwin\ngoarch: arm64\npkg: osslbench\n");
    char path[4096], name[256];

    for (size_t i = 0; i < NSIGS; i++) {
        sigctx s = {.a = &SIGS[i]};
        snprintf(name, sizeof name, "KeyGen/%s", SIGS[i].name);
        bench(name, op_keygen, &s);
    }
    for (size_t i = 0; i < NSIGS; i++) {
        sigctx *s = calloc(1, sizeof *s);
        s->a = &SIGS[i];
        s->k = genkey(s->a);
        snprintf(name, sizeof name, "Sign/%s", SIGS[i].name);
        bench(name, op_sign, s);
        op_sign(s);
        snprintf(name, sizeof name, "Verify/%s", SIGS[i].name);
        bench(name, op_verify, s);
        EVP_PKEY_free(s->k);
        free(s);
    }
    for (size_t i = 0; i < NSIGS; i++) {
        snprintf(path, sizeof path, "%s/%s-server.key", keysdir, SIGS[i].name);
        blob b = read_pem_der(path);
        snprintf(name, sizeof name, "ParsePKCS8/%s", SIGS[i].name);
        bench(name, op_parse_pkcs8, &b);
        snprintf(path, sizeof path, "%s/%s-server-seed.key", keysdir, SIGS[i].name);
        FILE *f = fopen(path, "r");
        if (f) {
            fclose(f);
            blob s = read_pem_der(path);
            snprintf(name, sizeof name, "ParsePKCS8/%s-seedonly", SIGS[i].name);
            bench(name, op_parse_pkcs8, &s);
        }
    }
    for (size_t i = 0; i < NSIGS; i++) {
        snprintf(path, sizeof path, "%s/%s-server.crt", keysdir, SIGS[i].name);
        blob b = read_pem_der(path);
        snprintf(name, sizeof name, "ParseCert/%s", SIGS[i].name);
        bench(name, op_parse_cert, &b);
    }
    for (size_t i = 0; i < NSIGS; i++) {
        chainctx c;
        snprintf(path, sizeof path, "%s/%s-server.crt", keysdir, SIGS[i].name);
        c.leaf = load_cert(path);
        c.inters = sk_X509_new_null();
        snprintf(path, sizeof path, "%s/%s-inter.crt", keysdir, SIGS[i].name);
        sk_X509_push(c.inters, load_cert(path));
        c.store = X509_STORE_new();
        snprintf(path, sizeof path, "%s/%s-root.crt", keysdir, SIGS[i].name);
        X509_STORE_add_cert(c.store, load_cert(path));
        snprintf(name, sizeof name, "VerifyChain/%s", SIGS[i].name);
        bench(name, op_verify_chain, &c);
    }
    for (size_t i = 0; i < NGROUPS; i++) {
        kexctx k = {.g = &GROUPS[i]};
        k.client = group_keygen(k.g);
        k.sharelen = EVP_PKEY_get1_encoded_public_key(k.client, &k.share);
        CHECK(k.sharelen > 0);
        op_server(&k); /* fills k.reply */
        snprintf(name, sizeof name, "KEX/%s/client-share", GROUPS[i].name);
        bench(name, op_client_share, &k);
        snprintf(name, sizeof name, "KEX/%s/server", GROUPS[i].name);
        bench(name, op_server, &k);
        snprintf(name, sizeof name, "KEX/%s/client-finish", GROUPS[i].name);
        bench(name, op_client_finish, &k);
        fprintf(stderr, "# %s share=%zu reply=%zu\n", GROUPS[i].name, k.sharelen, k.replylen);
    }
    return 0;
}
```

</details>

<details>
<summary><code>osslbench/osslhs.c</code>: OpenSSL handshake benchmarks</summary>

```c
/*
 * osslhs.c: TLS 1.3 handshake benchmark for libssl, client and server in one
 * thread, connected by memory BIOs. One op is one complete handshake plus one
 * byte of application data from the server (so the client processes any
 * NewSessionTicket), which is what gobench/handshake_test.go measures.
 *
 * Output is in Go benchmark format with the same extra metrics:
 *   c2s-B, s2c-B, flight1-B (server's first flight), hrr.
 *
 * Build: cc -O2 osslhs.c -I$PREFIX/include -L$PREFIX/lib -lssl -lcrypto -o osslhs
 * Run:   ./osslhs <keys dir> [-count N] [-time seconds] [-filter substr]
 */
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *keysdir;
static double runtime_s = 1.0;
static int count = 1;
static const char *filter;

static uint64_t now_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static void die(const char *what) {
    fprintf(stderr, "error: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}
#define CHECK(x) do { if (!(x)) die(#x); } while (0)

typedef struct { const char *kex, *cert; int mtls, resume; } hscase;
typedef struct { size_t c2s, s2c, flight1; int hrr; const char *group; } hsresult;

static SSL_CTX *sctx, *cctx;
static SSL_SESSION *session;

static void path(char *buf, size_t n, const char *cert, const char *suffix) {
    snprintf(buf, n, "%s/%s%s", keysdir, cert, suffix);
}

static void setup(const hscase *c) {
    char p[4096], q[4096];
    sctx = SSL_CTX_new(TLS_server_method());
    cctx = SSL_CTX_new(TLS_client_method());
    CHECK(sctx && cctx);
    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
    path(p, sizeof p, c->cert, "-server-chain.crt");
    path(q, sizeof q, c->cert, "-server.key");
    CHECK(SSL_CTX_use_certificate_chain_file(sctx, p) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(sctx, q, SSL_FILETYPE_PEM) == 1);
    path(p, sizeof p, c->cert, "-root.crt");
    CHECK(SSL_CTX_load_verify_locations(cctx, p, NULL) == 1);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    if (c->mtls) {
        CHECK(SSL_CTX_load_verify_locations(sctx, p, NULL) == 1);
        SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        path(p, sizeof p, c->cert, "-client-chain.crt");
        path(q, sizeof q, c->cert, "-client.key");
        CHECK(SSL_CTX_use_certificate_chain_file(cctx, p) == 1);
        CHECK(SSL_CTX_use_PrivateKey_file(cctx, q, SSL_FILETYPE_PEM) == 1);
    }
    if (c->resume) {
        SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_set_num_tickets(sctx, 1);
        SSL_CTX_set_session_id_context(sctx, (const unsigned char *)"b", 1);
    } else {
        SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
        SSL_CTX_set_num_tickets(sctx, 0);
        SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF);
    }
    if (strcmp(c->kex, "default") != 0) {
        CHECK(SSL_CTX_set1_groups_list(cctx, c->kex) == 1);
        /* OpenSSL's default server list has no pure ML-KEM and no
         * SecP256r1MLKEM768/SecP384r1MLKEM1024, so let the server accept
         * the forced group explicitly (Go's server has them all, except
         * pure MLKEM1024, which gobench enables the same way). */
        CHECK(SSL_CTX_set1_groups_list(sctx, c->kex) == 1);
    }
}

static size_t move(BIO *from, BIO *to) {
    char buf[16384];
    size_t total = 0;
    int n;
    while ((n = BIO_read(from, buf, sizeof buf)) > 0) {
        CHECK(BIO_write(to, buf, n) == n);
        total += n;
    }
    return total;
}

static void handshake(const hscase *c, hsresult *r) {
    SSL *cl = SSL_new(cctx), *sv = SSL_new(sctx);
    BIO *c_in = BIO_new(BIO_s_mem()), *c_out = BIO_new(BIO_s_mem());
    BIO *s_in = BIO_new(BIO_s_mem()), *s_out = BIO_new(BIO_s_mem());
    SSL_set_bio(cl, c_in, c_out);
    SSL_set_bio(sv, s_in, s_out);
    SSL_set_connect_state(cl);
    SSL_set_accept_state(sv);
    CHECK(SSL_set1_host(cl, "server.example.com") == 1);
    SSL_set_tlsext_host_name(cl, "server.example.com");
    if (c->resume && session) SSL_set_session(cl, session);

    memset(r, 0, sizeof *r);
    int cdone = 0, sdone = 0, c_flights = 0, s_flights = 0;
    while (!cdone || !sdone) {
        if (!cdone) {
            int rc = SSL_do_handshake(cl);
            if (rc == 1) cdone = 1;
            else CHECK(SSL_get_error(cl, rc) == SSL_ERROR_WANT_READ);
        }
        size_t n = move(c_out, s_in);
        if (n) { r->c2s += n; c_flights++; }
        if (!sdone) {
            int rc = SSL_do_handshake(sv);
            if (rc == 1) sdone = 1;
            else CHECK(SSL_get_error(sv, rc) == SSL_ERROR_WANT_READ);
        }
        n = move(s_out, c_in);
        if (n) {
            r->s2c += n;
            s_flights++;
            if (s_flights == 1) r->flight1 = n;
        }
    }
    /* With a HelloRetryRequest the server's first flight is only the HRR and
     * the client sends a second ClientHello: three client flights, not two. */
    r->hrr = c_flights > 2;
    if (r->hrr) r->flight1 = 0;
    char one = 1;
    CHECK(SSL_write(sv, &one, 1) == 1);
    r->s2c += move(s_out, c_in);
    CHECK(SSL_read(cl, &one, 1) == 1);
    r->group = SSL_get0_group_name(cl);
    if (c->resume) {
        /* TLS 1.3 sessions are single-use: keep the newest ticket, as Go's
         * client session cache does. */
        CHECK(!session || SSL_session_reused(cl));
        if (session) SSL_SESSION_free(session);
        session = SSL_get1_session(cl);
    }
    /* Mark both ends as cleanly shut down without sending close_notify (the
     * Go benchmark does not send it either). Freeing an SSL that was not
     * shut down marks its session as not resumable. */
    SSL_set_shutdown(cl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    SSL_set_shutdown(sv, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    SSL_free(cl);
    SSL_free(sv);
}

static const char *KEX[] = {"default", "x25519", "secp256r1", "secp384r1", "X25519MLKEM768",
                            "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"};
static const char *CERTS[] = {"rsa2048", "p256", "p384", "ed25519", "mldsa44", "mldsa65", "mldsa87",
                               "mldsa44-p256ca", "mldsa65-p256ca", "mldsa87-p256ca"};

static void run(hscase c) {
    char name[256];
    snprintf(name, sizeof name, "Handshake/kex=%s/cert=%s/mtls=%d/resume=%d", c.kex, c.cert, c.mtls, c.resume);
    if (filter && !strstr(name, filter)) return;
    setup(&c);
    hsresult r;
    session = NULL;
    if (c.resume) handshake(&c, &r); /* prime */
    uint64_t end = now_ns() + (uint64_t)(runtime_s * 1e8);
    while (now_ns() < end) handshake(&c, &r);
    for (int i = 0; i < count; i++) {
        size_t n = 0;
        uint64_t start = now_ns(), stop = start + (uint64_t)(runtime_s * 1e9), t = start;
        while (t < stop) { handshake(&c, &r); n++; t = now_ns(); }
        printf("Benchmark%s\t%zu\t%.0f ns/op\t%zu c2s-B\t%zu s2c-B\t%zu flight1-B\t%d hrr\n", name, n,
               (double)(t - start) / n, r.c2s, r.s2c, r.flight1, r.hrr);
        fflush(stdout);
    }
    fprintf(stderr, "# %s group=%s\n", name, r.group ? r.group : "?");
    if (session) SSL_SESSION_free(session);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <keys dir> [-count N] [-time s] [-filter s]\n", argv[0]); return 2; }
    keysdir = argv[1];
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "-count")) count = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-time")) runtime_s = atof(argv[++i]);
        else if (!strcmp(argv[i], "-filter")) filter = argv[++i];
    }
    printf("# %s\ngoos: darwin\ngoarch: arm64\npkg: osslhs\n", OpenSSL_version(OPENSSL_VERSION));
    for (size_t k = 0; k < sizeof KEX / sizeof *KEX; k++)
        for (size_t c = 0; c < 2; c++) run((hscase){KEX[k], c ? "mldsa65" : "p256", 0, 0});
    for (size_t c = 0; c < sizeof CERTS / sizeof *CERTS; c++) {
        run((hscase){"default", CERTS[c], 1, 0});
        if (strcmp(CERTS[c], "p256") && strcmp(CERTS[c], "mldsa65")) run((hscase){"default", CERTS[c], 0, 0});
    }
    run((hscase){"default", "p256", 1, 1});
    run((hscase){"default", "mldsa65", 1, 1});
    return 0;
}
```

</details>

<details>
<summary><code>cmd/goside/main.go</code>: Go end of the interoperability tests</summary>

```go
// goside: the Go end of the interoperability tests against openssl s_server
// and s_client. Prints the negotiated key exchange, whether a
// HelloRetryRequest happened, and the size of the peer's first flight.
//
//	goside server <keys> <cert> <addr>         serve mTLS once, print result
//	goside client <keys> <cert> <addr> [group] connect with mTLS, print result
//
// GODEBUG settings (tlsmlkem, tlssecpmlkem, tlsdemote256ecc) apply as usual.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// flightConn counts the bytes read between this side's writes: read[k] is
// what arrived after the k-th write. For a server read[0] is the ClientHello;
// for a client read[1] is the server's first flight (read[2] after a
// HelloRetryRequest, which makes the client write a second ClientHello).
type flightConn struct {
	net.Conn
	mu     sync.Mutex
	writes int
	read   [4]int
}

func (c *flightConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	if c.writes < len(c.read) {
		c.read[c.writes] += n
	}
	c.mu.Unlock()
	return n, err
}

func (c *flightConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	c.mu.Unlock()
	return c.Conn.Write(b)
}

var groups = map[string]tls.CurveID{
	"x25519": tls.X25519, "secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384,
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "MLKEM1024": tls.MLKEM1024,
}

func main() {
	mode, keys, cert, addr := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	role := map[string]string{"server": "-server", "client": "-client"}[mode]
	pair, err := tls.LoadX509KeyPair(filepath.Join(keys, cert+role+"-chain.crt"), keyFile(keys, cert, role))
	check(err)
	rootPEM, err := os.ReadFile(filepath.Join(keys, cert+"-root.crt"))
	check(err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rootPEM)
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}

	var conn *tls.Conn
	var raw *flightConn
	if mode == "server" {
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, pool
		l, err := net.Listen("tcp", addr)
		check(err)
		fmt.Fprintln(os.Stderr, "ready")
		c, err := l.Accept()
		check(err)
		raw = &flightConn{Conn: c}
		conn = tls.Server(raw, cfg)
	} else {
		cfg.RootCAs, cfg.ServerName = pool, "server.example.com"
		if len(os.Args) > 5 && os.Args[5] != "" {
			cfg.CurvePreferences = []tls.CurveID{groups[os.Args[5]]}
		}
		c, err := net.Dial("tcp", addr)
		check(err)
		raw = &flightConn{Conn: c}
		conn = tls.Client(raw, cfg)
	}
	if err := conn.Handshake(); err != nil {
		fmt.Printf("handshake failed: %v\n", err)
		os.Exit(1)
	}
	st := conn.ConnectionState()
	what, n := "client_hello_bytes", raw.read[0]
	if mode == "client" {
		what, n = "server_flight_bytes", raw.read[1]
		if st.HelloRetryRequest {
			n = raw.read[2]
		}
	}
	fmt.Printf("group=%v hrr=%v %s=%d peer_cert=%v\n", st.CurveID, st.HelloRetryRequest, what, n,
		st.PeerCertificates[0].SignatureAlgorithm)
	conn.Write([]byte("ok\n"))
	conn.Close()
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// keyFile returns the seed-only copy of an ML-DSA key (crypto/x509 does not
// parse OpenSSL's default seed+expanded encoding), else the key itself.
func keyFile(dir, cert, role string) string {
	if strings.HasPrefix(cert, "mldsa") {
		return filepath.Join(dir, cert+role+"-seed.key")
	}
	return filepath.Join(dir, cert+role+".key")
}
```

</details>

<details>
<summary><code>interop.sh</code>: Go ↔ OpenSSL interoperability tests</summary>

```sh
#!/bin/sh
# interop.sh <openssl binary> <keys dir>: Go <-> OpenSSL mTLS handshakes.
# Prints the negotiated group, HelloRetryRequest and flight sizes for each
# combination of defaults and Go GODEBUG settings, then checks every
# certificate algorithm in both directions.
set -u
OSSL=$1; K=$2; here=$(cd "$(dirname "$0")" && pwd); G=$here/goside
port=24443
ossl_server() { # cert [groups]
  $OSSL s_server -accept 127.0.0.1:$port -cert $K/$1-server.crt -cert_chain $K/$1-inter.crt -key $K/$1-server.key \
    -CAfile $K/$1-root.crt -Verify 1 -verify_return_error -tls1_3 -naccept 1 -quiet ${2:+-groups $2} >/dev/null 2>&1 &
  sleep 0.3
}
ossl_client() { # cert [groups]
  echo | $OSSL s_client -connect 127.0.0.1:$port -cert $K/$1-client.crt -cert_chain $K/$1-inter.crt -key $K/$1-client.key \
    -CAfile $K/$1-root.crt -verify_return_error -verify_hostname server.example.com -tls1_3 ${2:+-groups $2} \
    -msg 2>&1 | awk '/>>> .*ClientHello/ {getline; } /Negotiated TLS1.3 group/ {print "  openssl: " $0} /Verify return code/ {print "  openssl: " $0}'
}
echo "== $($OSSL version)"
echo "== Go client -> OpenSSL server (defaults on both sides), by Go GODEBUG"
for d in "" tlsmlkem=0 tlssecpmlkem=0 tlsdemote256ecc=0 "tlsmlkem=0,tlsdemote256ecc=0"; do
  ossl_server p256
  printf "GODEBUG=%-30s " "${d:-<none>}"; GODEBUG=$d $G client $K p256 127.0.0.1:$port
  wait
done
echo "== OpenSSL client (defaults) -> Go server, by Go GODEBUG"
for d in "" tlsmlkem=0 tlssecpmlkem=0 tlsdemote256ecc=0 "tlsmlkem=0,tlsdemote256ecc=0"; do
  printf "GODEBUG=%-30s " "${d:-<none>}"
  GODEBUG=$d $G server $K p256 127.0.0.1:$port 2>/dev/null & sleep 0.3
  ossl_client p256 >/dev/null; wait
done
echo "== OpenSSL client restricted to one group -> Go server (defaults)"
for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM768 MLKEM1024 x25519 secp256r1 secp384r1; do
  printf "%-20s " $g
  $G server $K p256 127.0.0.1:$port 2>/dev/null & sleep 0.3
  ossl_client p256 $g >/dev/null; wait
done
echo "== Go client with one group -> OpenSSL server (defaults)"
for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM1024 x25519 secp256r1 secp384r1; do
  ossl_server p256
  printf "%-20s " $g; $G client $K p256 127.0.0.1:$port $g
  wait
done
echo "== certificate algorithms, mTLS both ways"
for c in rsa2048 p256 p384 p521 ed25519 mldsa44 mldsa65 mldsa87 mldsa44-p256ca mldsa65-p256ca mldsa87-p256ca; do
  ossl_server $c; printf "%-8s Go client -> OpenSSL server: " $c; $G client $K $c 127.0.0.1:$port; wait
  printf "%-8s OpenSSL client -> Go server: " $c
  $G server $K $c 127.0.0.1:$port 2>/dev/null & sleep 0.3; ossl_client $c >/dev/null; wait
done
```

</details>

<details>
<summary><code>cmd/loadgen/main.go</code>: Ghostunnel load generator</summary>

```go
// loadgen: starts a Ghostunnel server in front of a local echo backend and
// opens TLS connections to it as fast as -conc workers can. Each connection
// does a full (or resumed) mTLS handshake, sends one byte, reads it back
// through the backend, and closes.
//
// Reports connections per second, connection latency percentiles, the
// Ghostunnel process's CPU time per connection, and (with -idle) its resident
// memory per open connection.
//
// Run: go run ./cmd/loadgen -ghostunnel <binary> -keys <dir> -cert mldsa65 -conc 32
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	bin     = flag.String("ghostunnel", "", "ghostunnel binary")
	keys    = flag.String("keys", "", "gen.sh output directory")
	cert    = flag.String("cert", "p256", "certificate algorithm for both server and client")
	conc    = flag.Int("conc", 1, "concurrent connection workers")
	dur     = flag.Duration("dur", 5*time.Second, "measurement duration")
	resume  = flag.Bool("resume", false, "resume TLS sessions (client session cache per worker)")
	kex     = flag.String("kex", "", "client key exchange group (default: Go defaults)")
	godebug = flag.String("godebug", "", "GODEBUG for the ghostunnel process")
	idle    = flag.Int("idle", 0, "instead of a load test, open this many idle connections and report memory")
	label   = flag.String("label", "", "label printed with the results")
)

var groups = map[string]tls.CurveID{
	"x25519": tls.X25519, "secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384,
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "MLKEM1024": tls.MLKEM1024,
}

func main() {
	flag.Parse()
	// The backend is a UNIX socket, and clients close with a reset
	// (SO_LINGER 0): at thousands of connections per second, TCP TIME_WAIT
	// would otherwise exhaust the ephemeral port range within seconds.
	sock, err := filepath.Abs(fmt.Sprintf("echo-%d.sock", os.Getpid()))
	check(err)
	echo, err := net.Listen("unix", sock)
	check(err)
	defer os.Remove(sock)
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	addr := freeAddr()
	cmd := exec.Command(*bin, "server", "--listen", addr, "--target", "unix:"+sock,
		"--keystore", filepath.Join(*keys, *cert+"-server-combined.pem"),
		"--cacert", filepath.Join(*keys, *cert+"-root.crt"), "--allow-all", "--quiet=all")
	cmd.Env = append(os.Environ(), "GODEBUG="+*godebug)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	check(cmd.Start())
	defer cmd.Process.Kill()
	waitListening(addr)

	cfg := clientConfig()
	if *idle > 0 {
		idleTest(cmd.Process.Pid, addr, cfg)
		return
	}
	run(addr, cfg, time.Second) // warm up
	cpu0 := cpuTime(cmd.Process.Pid)
	lat, elapsed := run(addr, cfg, *dur)
	cpu := cpuTime(cmd.Process.Pid) - cpu0
	slices.Sort(lat)
	n := len(lat)
	pct := func(p float64) float64 { return float64(lat[int(float64(n-1)*p)].Microseconds()) / 1000 }
	fmt.Printf("%s\tcert=%s\tkex=%s\tgodebug=%s\tresume=%v\tconc=%d\tconns=%d\tconn/s=%.0f\tp50_ms=%.2f\tp90_ms=%.2f\tp99_ms=%.2f\tgt_cpu_us/conn=%.0f\n",
		*label, *cert, orDefault(*kex), orDefault(*godebug), *resume, *conc, n, float64(n)/elapsed.Seconds(),
		pct(0.5), pct(0.9), pct(0.99), float64(cpu.Microseconds())/float64(n))
}

func clientConfig() *tls.Config {
	pair, err := tls.LoadX509KeyPair(filepath.Join(*keys, *cert+"-client-chain.crt"), keyFile(*keys, *cert, "client"))
	check(err)
	rootPEM, err := os.ReadFile(filepath.Join(*keys, *cert+"-root.crt"))
	check(err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rootPEM)
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool, ServerName: "server.example.com", MinVersion: tls.VersionTLS13}
	if *kex != "" {
		cfg.CurvePreferences = []tls.CurveID{groups[*kex]}
	}
	return cfg
}

func run(addr string, base *tls.Config, d time.Duration) ([]time.Duration, time.Duration) {
	var mu sync.Mutex
	var all []time.Duration
	var wg sync.WaitGroup
	start := time.Now()
	stop := start.Add(d)
	for range *conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := base.Clone()
			if *resume {
				cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			}
			var lat []time.Duration
			buf := make([]byte, 1)
			for time.Now().Before(stop) {
				t := time.Now()
				c := dial(addr, cfg)
				_, err := c.Write([]byte{1})
				check(err)
				_, err = io.ReadFull(c, buf)
				check(err)
				if *resume && len(lat) > 0 && !c.ConnectionState().DidResume {
					panic("did not resume")
				}
				c.Close()
				lat = append(lat, time.Since(t))
			}
			mu.Lock()
			all = append(all, lat...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return all, time.Since(start)
}

func idleTest(pid int, addr string, cfg *tls.Config) {
	var conns []*tls.Conn
	open := func(n int) {
		buf := make([]byte, 1)
		for range n {
			c := dial(addr, cfg)
			_, err := c.Write([]byte{1})
			check(err)
			_, err = io.ReadFull(c, buf)
			check(err)
			conns = append(conns, c)
		}
	}
	open(10)
	time.Sleep(time.Second)
	rss0 := rss(pid)
	open(*idle)
	time.Sleep(2 * time.Second)
	rss1 := rss(pid)
	fmt.Printf("%s\tcert=%s\tkex=%s\tidle_conns=%d\trss_before_KiB=%d\trss_after_KiB=%d\tKiB/conn=%.1f\n",
		*label, *cert, orDefault(*kex), *idle, rss0, rss1, float64(rss1-rss0)/float64(*idle))
	for _, c := range conns {
		c.Close()
	}
}

// dial opens a TCP connection that closes with a reset, and does the TLS
// handshake on it.
func dial(addr string, cfg *tls.Config) *tls.Conn {
	raw, err := net.Dial("tcp", addr)
	check(err)
	check(raw.(*net.TCPConn).SetLinger(0))
	c := tls.Client(raw, cfg)
	check(c.Handshake())
	return c
}

// cpuTime returns user+system CPU time of pid, from ps (10 ms resolution).
func cpuTime(pid int) time.Duration {
	out, err := exec.Command("ps", "-o", "time=", "-p", strconv.Itoa(pid)).Output()
	check(err)
	// [[hh:]mm:]ss.cc
	var d time.Duration
	for _, f := range strings.Split(strings.TrimSpace(string(out)), ":") {
		v, err := strconv.ParseFloat(f, 64)
		check(err)
		d = d*60 + time.Duration(v*float64(time.Second))
	}
	return d
}

func rss(pid int) int {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	check(err)
	v, err := strconv.Atoi(strings.TrimSpace(string(out)))
	check(err)
	return v
}

func listen() net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	return l
}

func freeAddr() string {
	l := listen()
	defer l.Close()
	return l.Addr().String()
}

func waitListening(addr string) {
	for i := 0; i < 200; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	panic("ghostunnel did not start")
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// keyFile returns the seed-only copy of an ML-DSA key (crypto/x509 does not
// parse OpenSSL's default seed+expanded encoding), else the key itself.
// Ghostunnel itself converts the seed+expanded form when it loads a key.
func keyFile(dir, cert, role string) string {
	if strings.HasPrefix(cert, "mldsa") {
		return filepath.Join(dir, cert+"-"+role+"-seed.key")
	}
	return filepath.Join(dir, cert+"-"+role+".key")
}
```

</details>

<details>
<summary><code>tables.py</code>: turns results/ into the tables on this page</summary>

```python
#!/usr/bin/env python3
"""tables.py: Markdown tables for the report from the files in results/."""
import re, statistics
from collections import defaultdict

def load(path):
    d, ex = defaultdict(list), defaultdict(dict)
    for line in open(path):
        if not line.startswith("Benchmark"):
            continue
        p = line.rstrip("\n").split("\t")
        name = re.sub(r"-\d+$", "", p[0].strip()).replace("Benchmark", "")
        for f in p[2:]:
            m = re.match(r"\s*([\d.]+) (\S+)", f)
            if m and m.group(2) == "ns/op":
                d[name].append(float(m.group(1)))
            elif m:
                ex[name][m.group(2)] = int(float(m.group(1)))
    return {k: statistics.median(v) / 1000 for k, v in d.items()}, ex

go, _ = load("results/go-default.txt")
rerun, _ = load("results/go-keygen-sign-rerun.txt")
go.update(rerun)  # clean rerun of KeyGen and Sign
fips, _ = load("results/go-fips140.txt")
o3, _ = load("results/ossl3-prims.txt")
o4, _ = load("results/ossl4-prims.txt")

def us(x):
    return "–" if x is None else (f"{x:,.0f}" if x >= 100 else f"{x:.1f}")

ALGS = ["rsa2048", "rsa3072", "p256", "p384", "p521", "ed25519", "mldsa44", "mldsa65", "mldsa87"]
LABEL = {"rsa2048": "RSA-2048", "rsa3072": "RSA-3072", "p256": "ECDSA P-256", "p384": "ECDSA P-384",
         "p521": "ECDSA P-521", "ed25519": "Ed25519", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65",
         "mldsa87": "ML-DSA-87", "mldsa44-p256ca": "ML-DSA-44 leaf, P-256 CAs",
         "mldsa65-p256ca": "ML-DSA-65 leaf, P-256 CAs", "mldsa87-p256ca": "ML-DSA-87 leaf, P-256 CAs"}

print("### sig ops")
print("| Algorithm | Op | Go 1.27.5 | OpenSSL 3.6.3 | OpenSSL 4.1.1 |\n|---|---|--:|--:|--:|")
for a in ALGS:
    for op in ["Sign", "Verify"]:
        k = f"{op}/{a}"
        print(f"| {LABEL[a]} | {op.lower()} | {us(go.get(k))} | {us(o3.get(k))} | {us(o4.get(k))} |")

print("\n### keygen / load / chain")
print("| Algorithm | Op | Go 1.27.5 | OpenSSL 3.6.3 | OpenSSL 4.1.1 |\n|---|---|--:|--:|--:|")
for a in ALGS:
    for op, lab in [("KeyGen", "key generation"), ("ParsePKCS8", "load PKCS#8 key"), ("ParseCert", "parse certificate"), ("VerifyChain", "verify 2-signature chain")]:
        k = f"{op}/{a}"
        print(f"| {LABEL[a]} | {lab} | {us(go.get(k))} | {us(o3.get(k))} | {us(o4.get(k))} |")

GROUPS = ["x25519", "secp256r1", "secp384r1", "secp521r1", "MLKEM512", "MLKEM768", "MLKEM1024",
          "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
print("\n### kex")
print("| Group | Go: client share | Go: server | Go: client finish | Go: client total | OpenSSL 4.1.1: client share | server | client finish | client total | OpenSSL 3.6.3: client total | server |\n|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|")
for g in GROUPS:
    def t(d):
        a, b, c = (d.get(f"KEX/{g}/{s}") for s in ["client-share", "server", "client-finish"])
        tot = a + c if a is not None else None
        return a, b, c, tot
    ga, gb, gc, gt = t(go); oa, ob, oc, ot = t(o4); _, pb, _, pt = t(o3)
    print(f"| {g} | {us(ga)} | {us(gb)} | {us(gc)} | {us(gt)} | {us(oa)} | {us(ob)} | {us(oc)} | {us(ot)} | {us(pt)} | {us(pb)} |")

print("\n### fips")
print("| Benchmark | Go default | Go `fips140=on` | Ratio |\n|---|--:|--:|--:|")
for k in ["KeyGen/p256", "KeyGen/p384", "KeyGen/ed25519", "KeyGen/mldsa44", "KeyGen/mldsa65", "KeyGen/mldsa87",
          "Sign/p256", "Sign/mldsa65", "Verify/mldsa65",
          "KEX/x25519/client-share", "KEX/secp256r1/client-share", "KEX/secp384r1/client-share",
          "KEX/MLKEM768/client-share", "KEX/X25519MLKEM768/client-share", "KEX/X25519MLKEM768/server",
          "KEX/SecP256r1MLKEM768/client-share"]:
    a, b = go.get(k), fips.get(k)
    print(f"| `{k}` | {us(a)} | {us(b)} | {b/a:.1f}× |")

ghs, gex = load("results/go-handshake.txt")
o3hs, o3ex = load("results/ossl3-handshake.txt")
o4hs, o4ex = load("results/ossl4-handshake.txt")
print("\n### handshake kex matrix (server auth only)")
print("| Client key exchange | Cert | Go | OpenSSL 3.6.3 | OpenSSL 4.1.1 | Client→server bytes (Go / OpenSSL 4.1) | Server first flight (Go / OpenSSL 4.1) |\n|---|---|--:|--:|--:|--:|--:|")
for k in ["default", "x25519", "secp256r1", "secp384r1", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"]:
    for c in ["p256", "mldsa65"]:
        n = f"Handshake/kex={k}/cert={c}/mtls=0/resume=0"
        print(f"| {k} | {LABEL[c]} | {us(ghs[n])} | {us(o3hs[n])} | {us(o4hs[n])} | {gex[n]['c2s-B']:,} / {o4ex[n]['c2s-B']:,} | {gex[n]['flight1-B']:,} / {o4ex[n]['flight1-B']:,} |")

print("\n### handshake cert matrix (default kex)")
print("| Certificate chain | mTLS | Go | OpenSSL 3.6.3 | OpenSSL 4.1.1 | Server first flight (Go) | Client→server bytes (Go) |\n|---|---|--:|--:|--:|--:|--:|")
for c in ["rsa2048", "p256", "p384", "ed25519", "mldsa44", "mldsa65", "mldsa87", "mldsa44-p256ca", "mldsa65-p256ca", "mldsa87-p256ca"]:
    for m in [0, 1]:
        n = f"Handshake/kex=default/cert={c}/mtls={m}/resume=0"
        if n not in ghs:
            continue
        print(f"| {LABEL[c]} | {'yes' if m else 'no'} | {us(ghs[n])} | {us(o3hs[n])} | {us(o4hs[n])} | {gex[n]['flight1-B']:,} | {gex[n]['c2s-B']:,} |")

print("\n### resumption")
print("| Chain | Full mTLS: Go | Resumed: Go | Resumed: OpenSSL 4.1.1 | Resumed client→server bytes (Go / OpenSSL 4.1) | Resumed server→client bytes (Go / OpenSSL 4.1) |\n|---|--:|--:|--:|--:|--:|")
for c in ["p256", "mldsa65"]:
    f = f"Handshake/kex=default/cert={c}/mtls=1/resume=0"; r = f"Handshake/kex=default/cert={c}/mtls=1/resume=1"
    print(f"| {LABEL[c]} | {us(ghs[f])} | {us(ghs[r])} | {us(o4hs[r])} | {gex[r]['c2s-B']:,} / {o4ex[r]['c2s-B']:,} | {gex[r]['s2c-B']:,} / {o4ex[r]['s2c-B']:,} |")

print("\n### sign dist")
def dist(path):
    out = {}
    for line in open(path):
        if line.startswith("Sign/"):
            p = line.split("\t"); out[p[0][5:]] = {kv.split("=")[0]: int(kv.split("=")[1]) for kv in p[1:]}
    return out
gd, od = dist("results/go-sign-dist.txt"), dist("results/ossl4-sign-dist.txt")
print("| Algorithm | Library | p50 | p90 | p99 | p99.9 | max | p99 / p50 |\n|---|---|--:|--:|--:|--:|--:|--:|")
for a in ["p256", "ed25519", "rsa2048", "mldsa44", "mldsa65", "mldsa87"]:
    for lib, d in [("Go", gd), ("OpenSSL 4.1.1", od)]:
        x = d[a]
        print(f"| {LABEL[a]} | {lib} | {us(x['p50']/1000)} | {us(x['p90']/1000)} | {us(x['p99']/1000)} | {us(x['p99.9']/1000)} | {us(x['max']/1000)} | {x['p99']/x['p50']:.1f}× |")

print("\n### e2e")
rows = defaultdict(list)
for line in open("results/e2e.txt"):
    f = dict(kv.split("=", 1) for kv in line.strip().split("\t")[1:])
    rows[(f["cert"], f["kex"], f["godebug"], f["resume"], f["conc"])].append(f)
print("| Chain | Client key exchange | Ghostunnel GODEBUG | Resumed | Workers | Connections/s | p50 ms | p99 ms | Ghostunnel CPU µs/conn |\n|---|---|---|---|--:|--:|--:|--:|--:|")
for k, v in rows.items():
    m = lambda x: statistics.median(float(r[x]) for r in v)
    print(f"| {LABEL[k[0]]} | {k[1]} | {k[2]} | {'yes' if k[3]=='true' else 'no'} | {k[4]} | {m('conn/s'):,.0f} | {m('p50_ms'):.2f} | {m('p99_ms'):.2f} | {m('gt_cpu_us/conn'):,.0f} |")
print("\n### idle")
print("| Chain | RSS per idle connection (KiB) |\n|---|--:|")
for line in open("results/e2e-idle.txt"):
    f = dict(kv.split("=", 1) for kv in line.strip().split("\t")[1:])
    print(f"| {LABEL[f['cert']]} | {float(f['KiB/conn']):.0f} |")
```

</details>

