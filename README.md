# Affine Hill Cipher

This program recovers the key from a known plaintext/ciphertext pair, then encrypts and decrypts a new plaintext with the recovered key.

## Requirements

* Java JDK 8 or later

## Files

* `src.java` — program
* `input.txt` — input
* `output.txt` — generated output

## Input

Create **input.txt** in the same directory as **src.java**.

It should be broken into three parts separated by a blank line:

```
THEQUICKBROWNFOXJUMPSOVERTHELAZYDOGS

DFAABFKKUALALZUJPEHVXZFFZSHPFRGOFGDN

MEET ME AT THE OLD BRIDGE AT NINE
```

The first part is the **known plaintext**, the second part is the **corresponding ciphertext**, and the third part is the **new plaintext to encrypt**.

Spaces and punctuation can be included in the input.

## Run

Compile:

```
javac src.java
```

Run:

```
java src
```

Or directly with JDK 11+:

```
java src.java
```

The result is written to **output.txt**.

## Output

Example:

```
Key: n = 3, K = [[6, 24, 1], [13, 16, 10], [20, 17, 15]], B = [4, 19, 7]

Encryption: AXPQ HY HW OOV EZK LKITOT BF NQWTC

Decryption: MEET ME AT THE OLD BRIDGE AT NINEK
```

The output shows the recovered key, the encrypted plaintext, and the decrypted result. There might be extra letters at the end of the decrypted text due to padding.