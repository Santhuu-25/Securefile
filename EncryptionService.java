import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.CancellationException;

/**
 * Provides streaming authenticated file encryption using:
 * - AES-256-GCM (128-bit authentication tag)
 * - PBKDF2WithHmacSHA256 (210,000 iterations)
 * - Unique random 16-byte salt and 12-byte base nonce per file
 *
 * File format SJF2:
 *   Header (41 bytes, also bound as AAD in every chunk):
 *     magic(4 = "SJF2") + version(1 = 2) + iterations(4) + chunkSize(4)
 *     + salt(16) + baseNonce(12)
 *   Repeated Chunks (index 0, 1, ...):
 *     ciphertextLength(4) + isFinalFlag(1) + aesGcmCiphertextAndTag(ciphertextLength)
 *   Inside encrypted plaintext stream before file data:
 *     fileNameLen(2) + fileNameUtf8(fileNameLen) + originalFileSize(8) + fileBytes
 */
public final class EncryptionService {

    public static final byte[] MAGIC_V2 = {'S', 'J', 'F', '2'};
    public static final byte[] MAGIC_V1 = {'S', 'J', 'F', '1'};
    public static final byte FORMAT_VERSION_V2 = 2;

    public static final int SALT_LENGTH = 16;
    public static final int NONCE_LENGTH = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final int GCM_TAG_BYTES = 16;
    public static final int KEY_BITS = 256;
    public static final int DEFAULT_ITERATIONS = 210_000;
    public static final int DEFAULT_CHUNK_SIZE = 64 * 1024; // 64 KiB
    public static final int HEADER_LENGTH = MAGIC_V2.length + 1 + 4 + 4 + SALT_LENGTH + NONCE_LENGTH; // 41 bytes
    public static final int MAX_METADATA_NAME_BYTES = 512;

    public static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    public static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final String ALGORITHM_SUMMARY = "AES-256-GCM + PBKDF2-HMAC-SHA256 (210k)";

    /**
     * Progress callback invoked during encryption or decryption.
     */
    public interface ProgressListener {
        void onProgress(String stage, long bytesProcessed, long totalBytes);

        default boolean isCancelled() {
            return false;
        }
    }

    /**
     * Summary returned after a successful encryption or decryption operation.
     */
    public record OperationResult(
            Path inputFile,
            Path outputFile,
            String originalFileName,
            long inputBytes,
            long outputBytes,
            long durationMs,
            String algorithm,
            String formatVersion,
            String details
    ) {
    }

    private EncryptionService() {
    }

    /**
     * Encrypts {@code inputFile} to {@code outputFile} using a password.
     * Never modifies or overwrites the original input file.
     * Writes to a temporary file first and moves it into place only on success.
     */
    public static OperationResult encryptFile(
            Path inputFile,
            Path outputFile,
            char[] password,
            ProgressListener listener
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
            throw new IOException("The selected input file does not exist or is not a regular file.");
        }
        if (FileManager.sameFilePath(inPath, outPath)) {
            throw new IOException("Output file must be different from the original input file.");
        }

        long startNanos = System.nanoTime();
        long totalBytes = Files.size(inPath);
        String originalFileName = inPath.getFileName().toString();
        byte[] nameBytes = truncateUtf8(originalFileName, MAX_METADATA_NAME_BYTES);

        report(listener, "Generating secure random salt & nonce...", 0, totalBytes);
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[SALT_LENGTH];
        byte[] baseNonce = new byte[NONCE_LENGTH];
        random.nextBytes(salt);
        random.nextBytes(baseNonce);

        report(listener, "Deriving AES-256 key (PBKDF2-HMAC-SHA256)...", 0, totalBytes);
        SecretKey key = deriveKey(password, salt, DEFAULT_ITERATIONS);

        checkCancelled(listener);

        byte[] header = buildHeader(DEFAULT_ITERATIONS, DEFAULT_CHUNK_SIZE, salt, baseNonce);
        byte[] metadata = buildMetadata(nameBytes, totalBytes);

        Path tempFile = null;
        byte[] readBuffer = new byte[DEFAULT_CHUNK_SIZE];
        byte[] nextReadBuffer = new byte[DEFAULT_CHUNK_SIZE];
        long bytesProcessed = 0;

        try {
            tempFile = FileManager.createTempOutputFile(outPath);

            try (InputStream in = new BufferedInputStream(Files.newInputStream(inPath), DEFAULT_CHUNK_SIZE);
                 DataOutputStream out = new DataOutputStream(
                         new BufferedOutputStream(Files.newOutputStream(tempFile), DEFAULT_CHUNK_SIZE))) {

                out.write(header);

                Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
                long chunkIndex = 0;

                // Read the first file payload chunk (may be 0 bytes for an empty file).
                int currentLen = readFully(in, readBuffer);

                if (currentLen == 0) {
                    // Empty file: emit a single final chunk containing only the metadata header.
                    checkCancelled(listener);
                    writeEncryptedChunk(out, cipher, key, header, baseNonce, chunkIndex, true, metadata);
                    report(listener, "Finalizing encrypted file...", 0, 0);
                } else {
                    boolean firstChunk = true;
                    while (true) {
                        checkCancelled(listener);

                        int nextLen = readFully(in, nextReadBuffer);
                        boolean isFinal = (nextLen == 0);

                        byte[] plainChunk;
                        if (firstChunk) {
                            plainChunk = new byte[metadata.length + currentLen];
                            System.arraycopy(metadata, 0, plainChunk, 0, metadata.length);
                            System.arraycopy(readBuffer, 0, plainChunk, metadata.length, currentLen);
                            firstChunk = false;
                        } else {
                            plainChunk = Arrays.copyOf(readBuffer, currentLen);
                        }

                        try {
                            writeEncryptedChunk(out, cipher, key, header, baseNonce, chunkIndex, isFinal, plainChunk);
                        } finally {
                            Arrays.fill(plainChunk, (byte) 0);
                        }

                        bytesProcessed += currentLen;
                        chunkIndex++;
                        report(listener, "Encrypting file data...", bytesProcessed, totalBytes);

                        if (isFinal) {
                            break;
                        }

                        // Swap buffers for the next iteration.
                        byte[] swap = readBuffer;
                        readBuffer = nextReadBuffer;
                        nextReadBuffer = swap;
                        currentLen = nextLen;
                    }
                }
                out.flush();
            }

            checkCancelled(listener);
            FileManager.moveTempToTarget(tempFile, outPath);
            tempFile = null;

            long outputBytes = Files.size(outPath);
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            report(listener, "Encryption complete.", totalBytes, totalBytes);

            return new OperationResult(
                    inPath,
                    outPath,
                    originalFileName,
                    totalBytes,
                    outputBytes,
                    durationMs,
                    ALGORITHM_SUMMARY,
                    "SJF2",
                    "File encrypted with unique random salt and nonce. Integrity tag embedded."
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
            throw new IOException("Encryption failed: " + ex.getMessage(), ex);
        } finally {
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(baseNonce, (byte) 0);
            Arrays.fill(metadata, (byte) 0);
            Arrays.fill(readBuffer, (byte) 0);
            Arrays.fill(nextReadBuffer, (byte) 0);
        }
    }

    /**
     * Derives a 256-bit AES key from a password and salt using PBKDF2WithHmacSHA256.
     */
    public static SecretKey deriveKey(char[] password, byte[] salt, int iterations)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, KEY_BITS);
        byte[] encoded = null;
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGORITHM);
            encoded = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(encoded, "AES");
        } finally {
            spec.clearPassword();
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
    }

    /**
     * Builds the 41-byte SJF2 header.
     */
    public static byte[] buildHeader(int iterations, int chunkSize, byte[] salt, byte[] baseNonce) {
        ByteBuffer buf = ByteBuffer.allocate(HEADER_LENGTH);
        buf.put(MAGIC_V2);
        buf.put(FORMAT_VERSION_V2);
        buf.putInt(iterations);
        buf.putInt(chunkSize);
        buf.put(salt);
        buf.put(baseNonce);
        return buf.array();
    }

    /**
     * Derives a unique 12-byte chunk nonce by XORing the 64-bit chunk index into the base nonce.
     */
    public static byte[] buildChunkNonce(byte[] baseNonce, long chunkIndex) {
        byte[] nonce = Arrays.copyOf(baseNonce, NONCE_LENGTH);
        for (int i = 0; i < 8; i++) {
            int shift = (7 - i) * 8;
            nonce[4 + i] ^= (byte) ((chunkIndex >>> shift) & 0xFF);
        }
        return nonce;
    }

    /**
     * Builds per-chunk AAD binding the full file header, chunk index, and final-chunk flag.
     */
    public static byte[] buildChunkAad(byte[] header, long chunkIndex, boolean isFinal) {
        ByteBuffer aad = ByteBuffer.allocate(header.length + 8 + 1);
        aad.put(header);
        aad.putLong(chunkIndex);
        aad.put((byte) (isFinal ? 1 : 0));
        return aad.array();
    }

    private static byte[] buildMetadata(byte[] nameBytes, long originalFileSize) {
        ByteBuffer buf = ByteBuffer.allocate(2 + nameBytes.length + 8);
        buf.putShort((short) nameBytes.length);
        buf.put(nameBytes);
        buf.putLong(originalFileSize);
        return buf.array();
    }

    private static void writeEncryptedChunk(
            DataOutputStream out,
            Cipher cipher,
            SecretKey key,
            byte[] header,
            byte[] baseNonce,
            long chunkIndex,
            boolean isFinal,
            byte[] plainChunk
    ) throws IOException, GeneralSecurityException {
        byte[] chunkNonce = buildChunkNonce(baseNonce, chunkIndex);
        byte[] aad = buildChunkAad(header, chunkIndex, isFinal);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, chunkNonce));
        cipher.updateAAD(aad);
        byte[] encrypted = cipher.doFinal(plainChunk);
        try {
            out.writeInt(encrypted.length);
            out.writeByte(isFinal ? 1 : 0);
            out.write(encrypted);
        } finally {
            Arrays.fill(encrypted, (byte) 0);
            Arrays.fill(chunkNonce, (byte) 0);
        }
    }

    private static int readFully(InputStream in, byte[] buffer) throws IOException {
        int total = 0;
        while (total < buffer.length) {
            int read = in.read(buffer, total, buffer.length - total);
            if (read == -1) {
                break;
            }
            total += read;
        }
        return total;
    }

    private static byte[] truncateUtf8(String value, int maxBytes) {
        byte[] full = value.getBytes(StandardCharsets.UTF_8);
        if (full.length <= maxBytes) {
            return full;
        }
        int end = maxBytes;
        // Back up if cutting in the middle of a multi-byte UTF-8 sequence.
        while (end > 0 && (full[end] & 0xC0) == 0x80) {
            end--;
        }
        return Arrays.copyOf(full, end);
    }

    private static void report(ProgressListener listener, String stage, long processed, long total) {
        if (listener != null) {
            listener.onProgress(stage, processed, total);
        }
    }

    private static void checkCancelled(ProgressListener listener) {
        if (listener != null && listener.isCancelled()) {
            throw new CancellationException("Operation was cancelled by the user.");
        }
    }
}
