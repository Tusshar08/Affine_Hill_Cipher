# Affine Hill Cipher: Known-Plaintext Key Recovery

A Java implementation of a **known-plaintext attack on the affine Hill cipher**. Given one plaintext/ciphertext pair, the program recovers the block size `n`, the key matrix `K` and the shift vector `B`, then uses the recovered key to encrypt and decrypt a new message.

> Assignment 1 for *Cryptography and Cryptanalysis* (SIL7159), IIT Delhi.

## The cipher

The affine Hill cipher encrypts each block of `n` letters (A=0 … Z=25) as

```
C = P · K + B   (mod 26)
```

where `K` is an invertible `n × n` matrix mod 26 and `B` is a length-`n` shift vector.

## How the attack works

1. Clean both texts down to letters and split them into `n`-letter blocks, trying `n = 2 … 10`.
2. Subtract pairs of blocks to cancel the shift: `ΔC = ΔP · K (mod 26)`.
3. Pick `n` difference rows whose plaintext matrix is invertible mod 26 and solve `K = ΔP⁻¹ · ΔC`.
4. Recover the shift from any block: `B = C − P · K`.
5. Check the candidate key against the whole known pair. The first `n` that checks out is the answer.

Encryption keeps the original spacing and punctuation of the message. The plaintext is padded to a whole number of blocks, so a decryption can end with a few extra padding letters.

The full write-up is in [`docs/report.pdf`](docs/report.pdf).

## Project structure

```
.
├── src/
│   └── AffineHillCipher.java       # Key recovery, cipher, matrix and text utilities
├── examples/
│   ├── known-plaintext-1/          # n = 3
│   ├── known-plaintext-2/          # n = 3
│   ├── known-plaintext-3/          # n = 4
│   ├── unrecoverable-short/        # known pair too short to pin down a key
│   └── unrecoverable-repetitive/   # repetitive pair gives no invertible system
├── docs/
│   └── report.pdf
└── README.md
```

## Requirements

- Java JDK 8 or later

## Build and run

```sh
javac -d out src/AffineHillCipher.java
java -cp out AffineHillCipher examples/known-plaintext-1/input.txt output.txt
```

Usage: `java AffineHillCipher [inputFile] [outputFile]`. With no arguments it reads `input.txt` and writes `output.txt` in the current directory.

## Input format

Three blocks of text separated by blank lines:

```
<known plaintext>

<corresponding ciphertext>

<new plaintext to encrypt>
```

Example:

```
The quick brown fox runs west, then hides quietly in the tall grass.

KQJ DPRWX PPWUA KBY WDLA KKTJ, KQJK GBRKK DPRNHSW BV KQJ YCQG OWZFZ.

Protect the base, hold your position and wait for backup.
```

## Output format

```
Key: n = 3, K = [[2, 3, 1], [1, 4, 5], [3, 2, 6]], B = [5, 1, 9]

Encryption: QMLBAIF SJO RSOH, LBPS XNPS KDCVZWDJ BHO VFBM CHO EFBJZAEK.

Decryption: PROTECT THE BASE, HOLD YOUR POSITION AND WAIT FOR BACKUPKL.
```

If no key fits the known pair (see the two `unrecoverable-*` examples), the program stops with `IllegalStateException: Valid key not found` and writes no output file.
