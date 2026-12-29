# SECURE JAVA FILE — Project Documentation

## 1. Overview

**Secure Java File** is a standalone, 100% pure Java desktop application designed to make modern authenticated file encryption approachable for beginners while maintaining strong cryptographic security.

| Property | Value |
|---|---|
| Language | Java 17+ (100% pure Java, no third-party dependencies) |
| User Interface | Java Swing with custom-painted dark theme |
| Cipher | AES-256-GCM (128-bit authentication tag) |
| Key Derivation | PBKDF2WithHmacSHA256 (210,000 iterations, 256-bit key) |
| CSPRNG | `java.security.SecureRandom` |
| File Format | `SJF2` (streaming chunked AEAD) + legacy `SJF1` decryption |
| Platform Support | Windows, macOS, Linux (desktop JRE/JDK 17+) |

---

## 2. System Architecture

The application is divided into six focused classes inside `src/` following separation of concerns:

```text
SecureJavaFile (GUI / SwingWorker Controller)
   ├── UIComponents       (Theme palette, rounded cards, vector buttons, progress & strength bars)
   ├── FileManager        (File metadata, size/type detection, safe naming, atomic temp files)
   ├── PasswordValidator  (Strength scoring, constant-time match check, memory clearing)
   ├── EncryptionService  (PBKDF2 key derivation, chunked AES-256-GCM writer, SJF2 format)
   └── DecryptionService  (Format detection, streaming verifier for SJF2 & legacy SJF1)
```

### Class Responsibilities

1. **`SecureJavaFile.java`**
   - Renders the two-column responsive Swing interface (Workflow column on the left, Result Dashboard & Quick Start on the right).
   - Supports file browsing, drag-and-drop file loading, custom Save As selection, show/hide password toggle, live password strength feedback, cancelable `SwingWorker` background execution, overwrite confirmation, user guide dialog, and opening output folders.
2. **`EncryptionService.java`**
   - Generates a fresh 16-byte salt and 12-byte base nonce per encryption using `SecureRandom`.
   - Derives a 256-bit AES key via `PBKDF2WithHmacSHA256` with 210,000 iterations.
   - Encrypts files in 64 KiB streaming chunks so memory stays bounded even for large files.
   - Embeds the original filename and file size inside the encrypted stream (encrypted and authenticated).
3. **`DecryptionService.java`**
   - Detects `SJF2` or legacy `SJF1` format via the 4-byte magic header.
   - Validates all header fields (version, PBKDF2 iteration bounds, chunk size bounds) before allocating memory.
   - Verifies every chunk's AES-GCM tag, chunk index, final-chunk flag, EOF boundary, and original file size.
   - Moves the temporary output file to the target path only after all checks succeed; deletes temporary files on any failure or cancellation.
4. **`FileManager.java`**
   - Extracts human-readable file sizes and friendly file type descriptions.
   - Sanitizes filenames recovered from encrypted archives to prevent path traversal (`../`, `\`) and illegal/reserved Windows filenames (`CON`, `NUL`, etc.).
   - Ensures encryption outputs carry the `.sjf` extension and prevents input/output self-overwrite.
   - Uses same-directory temporary files with `ATOMIC_MOVE` fallback.
5. **`PasswordValidator.java`**
   - Scores password strength from 0–100 across length, character diversity, uniqueness, repetition penalties, common words, and sequential runs.
   - Uses a constant-time comparison for password confirmation.
   - Provides `clear(char[])` to overwrite sensitive password arrays after use.
6. **`UIComponents.java`**
   - Defines the dark navy / deep green theme palette, typography helpers, rounded dark grey cards, custom painted emerald/blue buttons, status badges, segmented password strength meter, animated progress bar, and vector shield logo.

---

## 3. Binary File Format (`SJF2`)

Every file created by Secure Java File uses the `SJF2` streaming authenticated format:

### File Header (41 bytes)

| Field | Size | Description |
|---|---|---|
| Magic | 4 bytes | ASCII `"SJF2"` (`0x53 0x4A 0x46 0x32`) |
| Version | 1 byte | Format version (`0x02`) |
| Iterations | 4 bytes | Big-endian PBKDF2 iteration count (default `210,000`) |
| Chunk Size | 4 bytes | Big-endian plaintext chunk size in bytes (default `65,536`) |
| Salt | 16 bytes | Random `SecureRandom` salt for PBKDF2 |
| Base Nonce | 12 bytes | Random `SecureRandom` base nonce for chunk nonce derivation |

### Chunk Stream (`index = 0, 1, 2, ...`)

| Field | Size | Description |
|---|---|---|
| Ciphertext Length | 4 bytes | Big-endian length of `ciphertext + 16-byte GCM tag` |
| Is Final Flag | 1 byte | `0x00` for intermediate chunks, `0x01` for final chunk |
| Payload + Tag | Variable | AES-256-GCM encrypted chunk followed by 128-bit tag |

### Per-Chunk Nonce & Associated Data (AAD)

- **Chunk Nonce (12 bytes)**: Copy of `baseNonce`, with bytes `[4..11]` XORed with the big-endian 64-bit `chunkIndex`. Guarantees unique nonces for every chunk under the same key.
- **AAD (50 bytes)**: `header (41 bytes) || chunkIndex (8 bytes) || isFinal (1 byte)`.

Binding the header, chunk index, and final flag into every chunk's AAD protects against:
- Header tampering (modified magic, version, iterations, chunk size, salt, or nonce)
- Bit flipping in ciphertext or tag
- Chunk reordering or duplication
- Truncation of trailing chunks
- Appending unexpected bytes after the final chunk

### Encrypted Metadata Header (Prefix of Chunk 0 Plaintext)

| Field | Size | Description |
|---|---|---|
| Filename Length | 2 bytes | Unsigned 16-bit UTF-8 byte length (max 512) |
| Filename | Variable | Original filename (UTF-8, encrypted) |
| Original File Size | 8 bytes | Big-endian 64-bit original byte length |

Because metadata is encrypted inside Chunk 0, even an **empty (0-byte) file** produces a valid, authenticated encrypted archive.

### Legacy Compatibility (`SJF1`)

`DecryptionService` also supports decrypting legacy `SJF1` files:
`magic("SJF1", 4) + salt(16) + nonce(12) + AES-GCM ciphertext/tag`.

---

## 4. Security Design Decisions

- **No Plaintext Passwords**: Passwords are read as `char[]`, passed to `PBEKeySpec`, cleared via `spec.clearPassword()`, and overwritten with `'\0'` in `finally` blocks.
- **Authenticated Encryption**: AES-256-GCM ensures both confidentiality and integrity. Any wrong password or tampered file throws `AEADBadTagException` and triggers `DecryptionAuthException`.
- **Safe Output Handling**: Output is written to a hidden-prefix temp file in the destination folder and moved to the final path only after all integrity checks pass.
- **No Automatic Overwrite**: The input file can never be selected as the output file, and existing output files require explicit user confirmation.
- **Offline Privacy**: No network sockets, telemetry, or external services exist anywhere in the codebase.

---

## 5. Testing Checklist

| # | Test Scenario | Expected Outcome |
|---|---|---|
| 1 | Encrypt a text file | Creates valid `.sjf` file with `SJF2` header and unique salt/nonce |
| 2 | Decrypt the encrypted file | Restores plaintext file without error |
| 3 | Verify restored file matches original | Byte-for-byte SHA-256 and content equality |
| 4 | Wrong password on decryption | Fails safely with clear auth error; no plaintext file created |
| 5 | Invalid / non-SJF / truncated / tampered file | Rejects file safely; detects single-bit flip, truncation & trailing bytes |
| 6 | Empty (0-byte) file round-trip | Encrypts and decrypts back to exact 0-byte file |
| 7 | Large multi-chunk file (e.g., 20 MB+) | Streams in 64 KiB chunks with exact round-trip match |
| 8 | Two encryptions of same file & password | Produces different ciphertext (unique salt & nonce) |
| 9 | Legacy `SJF1` file decryption | Decrypts successfully and matches original content |
| 10 | Password validation & filename sanitization | Rejects short/mismatched passwords; neutralizes path traversal |

---

## 6. Known Limitations

- **Lost Password Recovery**: Intentionally impossible. Without the original password, decryption is computationally infeasible.
- **Large File Speed**: Throughput depends on disk speed and CPU AES-NI hardware acceleration. Key derivation intentionally takes a fraction of a second (210,000 PBKDF2 iterations) to resist brute-force attacks.
- **Single-File Operation**: Encrypts or decrypts one file at a time (to protect multiple files together, archive them into a `.zip` first).
