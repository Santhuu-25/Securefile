# SECURE JAVA FILE

**Protect Your Files with Advanced Encryption.**

A complete, beginner-friendly desktop file encryption and decryption utility built using **100% Java** (Java Swing + Java Cryptography Architecture) with **zero external dependencies**.

---

## Features

- **Modern Dark Desktop UI**: Dark navy / deep green theme with emerald green primary accents, dark grey cards, rounded vector buttons, and a live Result Dashboard.
- **File Selection & Inspection**: Browse button or drag-and-drop support; displays selected filename, formatted file size, and friendly file type.
- **Password Security**:
  - Password and Confirm Password fields.
  - Show / Hide password toggle button.
  - Real-time Password Strength Meter (`Weak`, `Fair`, `Good`, `Strong`) with actionable feedback.
  - Validation before encryption (minimum 8 characters, confirmation match, weak-password warning).
- **Strong Authenticated Encryption (`SJF2` Format)**:
  - **AES-256-GCM** with 128-bit authentication tag.
  - **PBKDF2WithHmacSHA256** key derivation (210,000 iterations).
  - Unique random **16-byte salt** and **12-byte base nonce** generated via `SecureRandom` for every encryption.
  - Streaming 64 KiB chunk processing supports empty files and large files with low memory usage and real-time progress.
  - Encrypted metadata stores original filename and size inside the authenticated stream.
  - Backward-compatible decryption for legacy **`SJF1`** files.
- **Safety Guarantees**:
  - Never saves passwords in plain text; clears sensitive memory arrays after use.
  - Never overwrites the original input file.
  - Prompts for confirmation before replacing an existing output file.
  - Uses temporary files during encryption/decryption and moves into place only after full verification.
  - Detects wrong passwords, modified bytes, chunk reordering, truncation, and trailing garbage.
- **Result Dashboard**:
  - Live status badge (`READY`, `ENCRYPTING`, `DECRYPTING`, `SUCCESS`, `FAILED`, `CANCELLED`).
  - Original filename, output filename, size before/after, algorithm, duration, and integrity check result.
  - One-click **Open Output Folder** button and **Cancel** / **Reset** controls.

---

## Requirements

- **JDK 17 or later** (JDK 17 or JDK 21 LTS recommended).
- Works on **Windows, macOS, and Linux**.
- No external JARs, Maven, Gradle, or internet connection required.

### Installing JDK 17+ (if not installed)

Check if Java is installed by running:
```bash
java -version
javac -version
```

If not found:
- **Windows**: Download from [Adoptium Eclipse Temurin JDK 17/21](https://adoptium.net/) or install via `winget install EclipseAdoptium.Temurin.17.JDK`
- **macOS**: `brew install --cask temurin@17`
- **Linux (Ubuntu/Debian)**: `sudo apt install openjdk-17-jdk`

---

## Quick Start

### Option 1: Windows One-Click Script
Double-click **`RUN_PROJECT.bat`** in the `SecureJavaFile` folder. It checks for `javac`/`java`, compiles all files in `src\` into `out\`, and launches the application.

### Option 2: Command Line (Windows)
```bat
cd SecureJavaFile
mkdir out
javac -encoding UTF-8 -d out src\*.java
java -cp out SecureJavaFile
```

### Option 3: Command Line (macOS / Linux)
```bash
cd SecureJavaFile
mkdir -p out
javac -encoding UTF-8 -d out src/*.java
java -cp out SecureJavaFile
```

### Option 4: Open in Any Java IDE
- **IntelliJ IDEA**: `File → Open...` → select `SecureJavaFile` → mark `src` as Sources Root → run `SecureJavaFile.main()`.
- **Eclipse**: `File → New → Java Project` → uncheck default location → point to `SecureJavaFile` → run `SecureJavaFile.java`.
- **NetBeans**: Create a new Java with Ant project using existing sources (`src`) → run `SecureJavaFile`.
- **VS Code**: Install the *Extension Pack for Java* → open `SecureJavaFile` folder → click **Run** above `main` in `src/SecureJavaFile.java`.

---

## How to Use

1. **Select a File**: Click **Browse...** (or drag and drop a file onto the app window).
2. **Check Output Location**: A safe default output path is suggested automatically (`.sjf` for encryption). Click **Save As...** to change it.
3. **Enter a Password**:
   - When **encrypting**, enter a password (8+ characters) and re-type it in **Confirm Password**. Aim for a **Strong** rating.
   - When **decrypting**, enter the original password (confirmation is not required).
   - Use **Show / Hide** to verify what you typed.
4. **Encrypt or Decrypt**:
   - Click **Encrypt File** (green) to create a protected `.sjf` file.
   - Click **Decrypt File** (blue) to verify and restore a `.sjf` file.
5. **Review Results**: Check the **Result Dashboard** for status, file sizes, integrity verification, and click **Open Output Folder** to view the saved file.

---

## Project Structure

```text
SecureJavaFile/
├── src/
│   ├── SecureJavaFile.java       # Main Swing GUI & SwingWorker orchestration
│   ├── EncryptionService.java    # Streaming AES-256-GCM encryption (SJF2 format)
│   ├── DecryptionService.java    # Authenticated decryption (SJF2 + legacy SJF1)
│   ├── FileManager.java          # File inspection, safe paths, atomic temp files
│   ├── PasswordValidator.java    # Password strength meter & validation rules
│   └── UIComponents.java         # Custom dark theme, rounded cards, buttons & icons
├── README.md                     # Setup and usage guide
├── RUN_PROJECT.bat               # Windows compile & launch script
└── PROJECT_DOCUMENTATION.md      # Full architecture, format spec & security docs
```

---

## Important Security Notice

- Passwords are **never saved** anywhere in the encrypted file or application.
- If you forget or lose your password, the encrypted `.sjf` file **cannot** be recovered.
- Keep backups of important files before making changes.
