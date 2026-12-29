import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.CancellationException;

/**
 * Provides safe, authenticated decryption for Secure Java File archives.
 * Supports:
 * - SJF2: Streaming chunked AES-256-GCM with embedded encrypted metadata.
 * - SJF1: Legacy single-shot AES-256-GCM files for backward compatibility.
 *
 * All decryption writes to a temporary file and moves it to the target path
 * ONLY after every authentication tag, EOF marker, and integrity check passes.
 */
public final class DecryptionService {

    private static final int MIN_ITERATIONS = 100_000;
    private static final int MAX_ITERATIONS = 2_000_000;
    private static final int MIN_CHUNK_SIZE = 1024;
    private static final int MAX_CHUNK_SIZE = 16 * 1024 * 1024;

    private DecryptionService() {
    }

    /**
     * Thrown when the selected file does not match a valid Secure Java File format.
     */
    public static final class InvalidFileFormatException extends IOException {
        public InvalidFileFormatException(String message) {
            super(message);
        }
    }

    /**
     * Thrown when decryption fails authentication due to a wrong password or tampered file.
     */
    public static final class DecryptionAuthException extends SecurityException {
        public DecryptionAuthException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Quickly inspects the first 4 bytes of a file to detect its Secure Java File format.
     */
    public static String peekFormat(Path file) {
        if (file == null || !Files.isRegularFile(file)) {
            return "UNKNOWN";
        }
        try (var in = Files.newInputStream(file)) {
            byte[] magic = new byte[4];
            int read = in.readNBytes(magic, 0, 4);
            if (read < 4) {
                return "UNKNOWN";
            }
            if (Arrays.equals(magic, EncryptionService.MAGIC_V2)) {
                return "SJF2";
            }
            if (Arrays.equals(magic, EncryptionService.MAGIC_V1)) {
                return "SJF1";
            }
            return "UNKNOWN";
        } catch (IOException ex) {
            return "UNKNOWN";
        }
    }

    /**
     * Decrypts {@code inputFile} to {@code outputFile} using the original password.
     * Never writes partial or unauthenticated plaintext to {@code outputFile}.
     */
    public static EncryptionService.OperationResult decryptFile(
            Path inputFile,
            Path outputFile,
            char[] password,
            EncryptionService.ProgressListener listener
    ) throws IOException, GeneralSecurityException {
        if (inputFile == null || outputFile == null) {
            throw new IllegalArgumentException("Input and output paths must not be null.");
        }
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty.");
        }

        Path inPath = inputFile.toAbsolutePath().normalize();
        Path outPath = outputFile.toAbsolutePath().normalize();

        if (!Files.isRegularFile(inPath)) {
            throw new IOException("The selected encrypted file does not exist or is not a regular file.");
        }
        if (FileManager.sameFilePath(inPath, outPath)) {
            throw new IOException("Output file must be different from the encrypted input file.");
        }

        long fileSize = Files.size(inPath);
        if (fileSize < 4) {
            throw new InvalidFileFormatException(
                    "This file is too small to be a valid Secure Java File (.sjf)."
            );
        }

        String format = peekFormat(inPath);
        return switch (format) {
            case "SJF2" -> decryptV2(inPath, outPath, fileSize, password, listener);
            case "SJF1" -> decryptLegacyV1(inPath, outPath, fileSize, password, listener);
            default -> throw new InvalidFileFormatException(
                    "Invalid encrypted file format. Please choose a valid .sjf file created by Secure Java File."
            );
        };
    }

    private static EncryptionService.OperationResult decryptV2(
            Path inPath,
            Path outPath,
            long totalEncryptedBytes,
            char[] password,
            EncryptionService.ProgressListener listener
    ) throws IOException, GeneralSecurityException {
        if (totalEncryptedBytes < EncryptionService.HEADER_LENGTH + 4 + 1 + EncryptionService.GCM_TAG_BYTES) {
            throw new InvalidFileFormatException(
                    "The encrypted file is truncated or corrupted (incomplete SJF2 header)."
            );
        }

        long startNanos = System.nanoTime();
        byte[] header = new byte[EncryptionService.HEADER_LENGTH];
        byte[] salt = new byte[EncryptionService.SALT_LENGTH];
        byte[] baseNonce = new byte[EncryptionService.NONCE_LENGTH];
        Path tempFile = null;

        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(Files.newInputStream(inPath), EncryptionService.DEFAULT_CHUNK_SIZE))) {

            in.readFully(header);
            ByteBuffer hb = ByteBuffer.wrap(header);
            byte[] magic = new byte[4];
            hb.get(magic);
            if (!Arrays.equals(magic, EncryptionService.MAGIC_V2)) {
                throw new InvalidFileFormatException("Invalid SJF2 magic header.");
            }
            byte version = hb.get();
            if (version != EncryptionService.FORMAT_VERSION_V2) {
                throw new InvalidFileFormatException("Unsupported Secure Java File version: " + version);
            }
            int iterations = hb.getInt();
            if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
                throw new InvalidFileFormatException(
                        "Encrypted file contains an invalid key derivation iteration count."
                );
            }
            int chunkSize = hb.getInt();
            if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
                throw new InvalidFileFormatException("Encrypted file contains an invalid chunk size.");
            }
            hb.get(salt);
            hb.get(baseNonce);

            report(listener, "Deriving AES-256 key (PBKDF2-HMAC-SHA256)...", 0, totalEncryptedBytes);
            SecretKey key = EncryptionService.deriveKey(password, salt, iterations);

            checkCancelled(listener);

            tempFile = FileManager.createTempOutputFile(outPath);
            Cipher cipher = Cipher.getInstance(EncryptionService.CIPHER_TRANSFORMATION);

            long chunkIndex = 0;
            long encryptedBytesRead = EncryptionService.HEADER_LENGTH;
            long plaintextBytesWritten = 0;
            long expectedOriginalSize = -1;
            String embeddedFileName = FileManager.suggestDecryptOutput(inPath).getFileName().toString();
            boolean sawFinal = false;

            try (OutputStream out = new BufferedOutputStream(
                    Files.newOutputStream(tempFile), EncryptionService.DEFAULT_CHUNK_SIZE)) {

                while (!sawFinal) {
                    checkCancelled(listener);

                    int ciphertextLen;
                    try {
                        ciphertextLen = in.readInt();
                    } catch (EOFException eof) {
                        throw new InvalidFileFormatException(
                                "The encrypted file is incomplete or was unexpectedly truncated."
                        );
                    }

                    int maxExpectedCiphertext = chunkSize + EncryptionService.GCM_TAG_BYTES
                            + (chunkIndex == 0 ? 2 + EncryptionService.MAX_METADATA_NAME_BYTES + 8 : 0);
                    if (ciphertextLen < EncryptionService.GCM_TAG_BYTES || ciphertextLen > maxExpectedCiphertext) {
                        throw new InvalidFileFormatException(
                                "The encrypted file is corrupted (invalid chunk length)."
                        );
                    }

                    int flagByte = in.read();
                    if (flagByte != 0 && flagByte != 1) {
                        throw new InvalidFileFormatException(
                                "The encrypted file is corrupted (invalid chunk marker)."
                        );
                    }
                    boolean isFinal = (flagByte == 1);

                    byte[] encryptedChunk = new byte[ciphertextLen];
                    try {
                        in.readFully(encryptedChunk);
                    } catch (EOFException eof) {
                        throw new InvalidFileFormatException(
                                "The encrypted file is truncated or damaged."
                        );
                    }

                    byte[] chunkNonce = EncryptionService.buildChunkNonce(baseNonce, chunkIndex);
                    byte[] aad = EncryptionService.buildChunkAad(header, chunkIndex, isFinal);
                    byte[] plainChunk = null;

                    try {
                        cipher.init(Cipher.DECRYPT_MODE, key,
                                new GCMParameterSpec(EncryptionService.GCM_TAG_BITS, chunkNonce));
                        cipher.updateAAD(aad);
                        plainChunk = cipher.doFinal(encryptedChunk);
                    } catch (AEADBadTagException badTag) {
                        if (chunkIndex == 0) {
                            throw new DecryptionAuthException(
                                    "Decryption failed: incorrect password, or the encrypted file has been modified or corrupted.",
                                    badTag
                            );
                        }
                        throw new DecryptionAuthException(
                                "Tampering or corruption detected in encrypted data chunk #" + (chunkIndex + 1)
                                        + ". Decryption was aborted to keep you safe.",
                                badTag
                        );
                    } finally {
                        Arrays.fill(chunkNonce, (byte) 0);
                        Arrays.fill(encryptedChunk, (byte) 0);
                    }

                    try {
                        if (chunkIndex == 0) {
                            if (plainChunk.length < 10) {
                                throw new InvalidFileFormatException("Decrypted metadata header is invalid.");
                            }
                            ByteBuffer meta = ByteBuffer.wrap(plainChunk);
                            int nameLen = meta.getShort() & 0xFFFF;
                            if (nameLen > EncryptionService.MAX_METADATA_NAME_BYTES || meta.remaining() < nameLen + 8) {
                                throw new InvalidFileFormatException("Decrypted metadata header is corrupted.");
                            }
                            byte[] nameBytes = new byte[nameLen];
                            meta.get(nameBytes);
                            String rawName = new String(nameBytes, StandardCharsets.UTF_8);
                            embeddedFileName = FileManager.sanitizeFileName(rawName, embeddedFileName);
                            expectedOriginalSize = meta.getLong();
                            if (expectedOriginalSize < 0) {
                                throw new InvalidFileFormatException("Decrypted file size metadata is invalid.");
                            }

                            int dataOffset = meta.position();
                            int dataLen = plainChunk.length - dataOffset;
                            if (dataLen > 0) {
                                out.write(plainChunk, dataOffset, dataLen);
                                plaintextBytesWritten += dataLen;
                            }
                        } else {
                            out.write(plainChunk);
                            plaintextBytesWritten += plainChunk.length;
                        }
                    } finally {
                        Arrays.fill(plainChunk, (byte) 0);
                    }

                    encryptedBytesRead += 4L + 1L + ciphertextLen;
                    chunkIndex++;
                    sawFinal = isFinal;
                    report(listener, "Decrypting & verifying integrity...", encryptedBytesRead, totalEncryptedBytes);
                }

                // Ensure no trailing tampered or appended bytes exist after the final chunk.
                if (in.read() != -1) {
                    throw new DecryptionAuthException(
                            "Unexpected trailing data detected after the end of the encrypted file.",
                            null
                    );
                }
                if (expectedOriginalSize >= 0 && plaintextBytesWritten != expectedOriginalSize) {
                    throw new DecryptionAuthException(
                            "Decrypted file size does not match the authenticated original size.",
                            null
                    );
                }
                out.flush();
            }

            checkCancelled(listener);
            FileManager.moveTempToTarget(tempFile, outPath);
            tempFile = null;

            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            report(listener, "Decryption & integrity check complete.", totalEncryptedBytes, totalEncryptedBytes);

            String alg = "AES-256-GCM + PBKDF2-HMAC-SHA256 (" + (iterations / 1000) + "k)";
            return new EncryptionService.OperationResult(
                    inPath,
                    outPath,
                    embeddedFileName,
                    totalEncryptedBytes,
                    plaintextBytesWritten,
                    durationMs,
                    alg,
                    "SJF2",
                    "All " + chunkIndex + " encrypted chunk(s) passed AES-GCM integrity verification."
            );
        } catch (Throwable ex) {
            FileManager.deleteQuietly(tempFile);
            if (ex instanceof IOException ioEx) {
                throw ioEx;
            }
            if (ex instanceof GeneralSecurityException gsEx) {
                throw gsEx;
            }
            if (ex instanceof RuntimeException rEx) {
                throw rEx;
            }
            throw new IOException("Decryption failed: " + ex.getMessage(), ex);
        } finally {
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(baseNonce, (byte) 0);
            Arrays.fill(header, (byte) 0);
        }
    }

    /**
     * Backward-compatible decryption for legacy SJF1 single-shot encrypted files.
     */
    private static EncryptionService.OperationResult decryptLegacyV1(
            Path inPath,
            Path outPath,
            long totalEncryptedBytes,
            char[] password,
            EncryptionService.ProgressListener listener
    ) throws IOException, GeneralSecurityException {
        int headerLength = EncryptionService.MAGIC_V1.length
                + EncryptionService.SALT_LENGTH
                + EncryptionService.NONCE_LENGTH;
        if (totalEncryptedBytes < headerLength + EncryptionService.GCM_TAG_BYTES) {
            throw new InvalidFileFormatException(
                    "This SJF1 encrypted file is too short or corrupted."
            );
        }
        if (totalEncryptedBytes > 512L * 1024L * 1024L) {
            throw new IOException("Legacy SJF1 file exceeds the 512 MB single-shot limit.");
        }

        long startNanos = System.nanoTime();
        report(listener, "Reading legacy SJF1 encrypted file...", 0, totalEncryptedBytes);
        byte[] data = Files.readAllBytes(inPath);
        byte[] salt = new byte[EncryptionService.SALT_LENGTH];
        byte[] nonce = new byte[EncryptionService.NONCE_LENGTH];
        byte[] encrypted = new byte[data.length - headerLength];
        byte[] plain = null;
        Path tempFile = null;

        try {
            ByteBuffer in = ByteBuffer.wrap(data);
            byte[] magic = new byte[4];
            in.get(magic);
            in.get(salt);
            in.get(nonce);
            in.get(encrypted);

            report(listener, "Deriving AES-256 key (PBKDF2-HMAC-SHA256)...", totalEncryptedBytes / 3, totalEncryptedBytes);
            SecretKey key = EncryptionService.deriveKey(password, salt, EncryptionService.DEFAULT_ITERATIONS);

            checkCancelled(listener);

            report(listener, "Decrypting & verifying integrity...", (totalEncryptedBytes * 2) / 3, totalEncryptedBytes);
            Cipher cipher = Cipher.getInstance(EncryptionService.CIPHER_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(EncryptionService.GCM_TAG_BITS, nonce));
            try {
                plain = cipher.doFinal(encrypted);
            } catch (AEADBadTagException badTag) {
                throw new DecryptionAuthException(
                        "Decryption failed: incorrect password, or the encrypted file has been modified or corrupted.",
                        badTag
                );
            }

            checkCancelled(listener);

            tempFile = FileManager.createTempOutputFile(outPath);
            Files.write(tempFile, plain);
            FileManager.moveTempToTarget(tempFile, outPath);
            tempFile = null;

            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            report(listener, "Decryption complete.", totalEncryptedBytes, totalEncryptedBytes);

            String restoredName = FileManager.suggestDecryptOutput(inPath).getFileName().toString();
            return new EncryptionService.OperationResult(
                    inPath,
                    outPath,
                    restoredName,
                    totalEncryptedBytes,
                    plain.length,
                    durationMs,
                    EncryptionService.ALGORITHM_SUMMARY,
                    "SJF1 (Legacy)",
                    "Legacy SJF1 file decrypted and verified with AES-256-GCM."
            );
        } catch (Throwable ex) {
            FileManager.deleteQuietly(tempFile);
            if (ex instanceof IOException ioEx) {
                throw ioEx;
            }
            if (ex instanceof GeneralSecurityException gsEx) {
                throw gsEx;
            }
            if (ex instanceof RuntimeException rEx) {
                throw rEx;
            }
            throw new IOException("Decryption failed: " + ex.getMessage(), ex);
        } finally {
            Arrays.fill(data, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(nonce, (byte) 0);
            Arrays.fill(encrypted, (byte) 0);
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    private static void report(EncryptionService.ProgressListener listener, String stage, long processed, long total) {
        if (listener != null) {
            listener.onProgress(stage, processed, total);
        }
    }

    private static void checkCancelled(EncryptionService.ProgressListener listener) {
        if (listener != null && listener.isCancelled()) {
            throw new CancellationException("Operation was cancelled by the user.");
        }
    }
}
