import java.awt.Desktop;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Handles file inspection, safe naming, output path suggestions,
 * temporary file management, and opening containing folders.
 */
public final class FileManager {

    public static final String ENCRYPTED_EXTENSION = ".sjf";

    private static final SecureRandom TEMP_RANDOM = new SecureRandom();

    private static final Set<String> WINDOWS_RESERVED_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    private static final Map<String, String> FRIENDLY_TYPES = Map.ofEntries(
            Map.entry("sjf", "Secure Java File (Encrypted)"),
            Map.entry("txt", "Plain Text Document"),
            Map.entry("md", "Markdown Document"),
            Map.entry("csv", "CSV Spreadsheet"),
            Map.entry("log", "Log File"),
            Map.entry("pdf", "PDF Document"),
            Map.entry("doc", "Word Document"),
            Map.entry("docx", "Word Document"),
            Map.entry("xls", "Excel Spreadsheet"),
            Map.entry("xlsx", "Excel Spreadsheet"),
            Map.entry("ppt", "PowerPoint Presentation"),
            Map.entry("pptx", "PowerPoint Presentation"),
            Map.entry("png", "PNG Image"),
            Map.entry("jpg", "JPEG Image"),
            Map.entry("jpeg", "JPEG Image"),
            Map.entry("gif", "GIF Image"),
            Map.entry("webp", "WebP Image"),
            Map.entry("svg", "SVG Vector Image"),
            Map.entry("bmp", "Bitmap Image"),
            Map.entry("mp3", "MP3 Audio"),
            Map.entry("wav", "WAV Audio"),
            Map.entry("flac", "FLAC Audio"),
            Map.entry("mp4", "MP4 Video"),
            Map.entry("mkv", "MKV Video"),
            Map.entry("avi", "AVI Video"),
            Map.entry("mov", "QuickTime Video"),
            Map.entry("zip", "ZIP Archive"),
            Map.entry("rar", "RAR Archive"),
            Map.entry("7z", "7-Zip Archive"),
            Map.entry("tar", "TAR Archive"),
            Map.entry("gz", "GZIP Archive"),
            Map.entry("java", "Java Source File"),
            Map.entry("json", "JSON Data File"),
            Map.entry("xml", "XML Document"),
            Map.entry("sql", "SQL Script"),
            Map.entry("exe", "Windows Executable"),
            Map.entry("jar", "Java Archive")
    );

    private FileManager() {
    }

    /**
     * Metadata snapshot for a selected file.
     */
    public record FileInfo(
            Path path,
            String fileName,
            String extension,
            long sizeBytes,
            String formattedSize,
            String fileType,
            boolean isEncryptedExtension
    ) {
    }

    /**
     * Inspects a file on disk and returns formatted details for the UI.
     */
    public static FileInfo inspectFile(Path path) throws IOException {
        if (path == null) {
            throw new IllegalArgumentException("File path cannot be null.");
        }
        Path normalized = path.toAbsolutePath().normalize();
        if (!Files.exists(normalized)) {
            throw new IOException("The selected file does not exist: " + normalized);
        }
        if (!Files.isRegularFile(normalized)) {
            throw new IOException("The selected path is not a regular file.");
        }
        String fileName = normalized.getFileName().toString();
        String ext = extractExtension(fileName);
        long size = Files.size(normalized);
        String formattedSize = formatFileSize(size);
        String type = detectFileType(normalized, ext);
        boolean isSjf = fileName.toLowerCase(Locale.ROOT).endsWith(ENCRYPTED_EXTENSION);
        return new FileInfo(normalized, fileName, ext, size, formattedSize, type, isSjf);
    }

    /**
     * Extracts the lowercase extension without the leading dot, or empty string if none.
     */
    public static String extractExtension(String fileName) {
        if (fileName == null || fileName.isEmpty()) {
            return "";
        }
        int dot = fileName.lastIndexOf('.');
        if (dot <= 0 || dot == fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    /**
     * Formats a byte count into a human-readable string (B, KB, MB, GB, TB).
     */
    public static String formatFileSize(long bytes) {
        if (bytes < 0) {
            return "Unknown";
        }
        if (bytes == 0) {
            return "0 B (Empty)";
        }
        if (bytes < 1024) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unitIndex = -1;
        while (value >= 1024.0 && unitIndex < units.length - 1) {
            value /= 1024.0;
            unitIndex++;
        }
        return String.format(Locale.ROOT, "%.2f %s (%s bytes)",
                value, units[unitIndex], String.format(Locale.ROOT, "%,d", bytes));
    }

    /**
     * Formats a byte count concisely for compact dashboard badges.
     */
    public static String formatFileSizeCompact(long bytes) {
        if (bytes < 0) {
            return "Unknown";
        }
        if (bytes < 1024) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unitIndex = -1;
        while (value >= 1024.0 && unitIndex < units.length - 1) {
            value /= 1024.0;
            unitIndex++;
        }
        return String.format(Locale.ROOT, "%.2f %s", value, units[unitIndex]);
    }

    /**
     * Detects a beginner-friendly description of the file type.
     */
    public static String detectFileType(Path path, String ext) {
        if (ext != null && !ext.isEmpty()) {
            String mapped = FRIENDLY_TYPES.get(ext);
            if (mapped != null) {
                return mapped + " (." + ext + ")";
            }
        }
        try {
            String mime = Files.probeContentType(path);
            if (mime != null && !mime.isBlank()) {
                return mime + (ext != null && !ext.isEmpty() ? " (." + ext + ")" : "");
            }
        } catch (IOException | SecurityException ignored) {
            // Fall through to generic description.
        }
        if (ext != null && !ext.isEmpty()) {
            return ext.toUpperCase(Locale.ROOT) + " File (." + ext + ")";
        }
        return "Binary / Generic File";
    }

    /**
     * Suggests the default encrypted output file path by appending .sjf.
     */
    public static Path suggestEncryptOutput(Path input) {
        Path normalized = input.toAbsolutePath().normalize();
        String name = normalized.getFileName().toString();
        return normalized.resolveSibling(name + ENCRYPTED_EXTENSION);
    }

    /**
     * Ensures an encryption output file ends with the .sjf extension.
     */
    public static Path ensureSjfExtension(Path output) {
        Path normalized = output.toAbsolutePath().normalize();
        String name = normalized.getFileName().toString();
        if (name.toLowerCase(Locale.ROOT).endsWith(ENCRYPTED_EXTENSION)) {
            return normalized;
        }
        return normalized.resolveSibling(name + ENCRYPTED_EXTENSION);
    }

    /**
     * Suggests a safe default decrypted output path from an encrypted input file.
     */
    public static Path suggestDecryptOutput(Path input) {
        Path normalized = input.toAbsolutePath().normalize();
        String name = normalized.getFileName().toString();
        String candidate;
        if (name.toLowerCase(Locale.ROOT).endsWith(ENCRYPTED_EXTENSION) && name.length() > ENCRYPTED_EXTENSION.length()) {
            candidate = name.substring(0, name.length() - ENCRYPTED_EXTENSION.length());
        } else {
            candidate = name + ".decrypted";
        }
        candidate = sanitizeFileName(candidate, "decrypted_file");
        Path result = normalized.resolveSibling(candidate);
        if (sameFilePath(normalized, result)) {
            result = normalized.resolveSibling(candidate + ".decrypted");
        }
        return result;
    }

    /**
     * Returns a non-conflicting copy path such as "file (restored).txt" if needed.
     */
    public static Path resolveNonOverwritingPath(Path desired) {
        if (!Files.exists(desired)) {
            return desired;
        }
        Path parent = desired.toAbsolutePath().getParent();
        String fileName = desired.getFileName().toString();
        int dot = fileName.lastIndexOf('.');
        String base = (dot > 0) ? fileName.substring(0, dot) : fileName;
        String ext = (dot > 0) ? fileName.substring(dot) : "";
        for (int i = 1; i < 10_000; i++) {
            String nextName = base + " (" + i + ")" + ext;
            Path candidate = (parent != null) ? parent.resolve(nextName) : Paths.get(nextName);
            if (!Files.exists(candidate)) {
                return candidate;
            }
        }
        return desired;
    }

    /**
     * Sanitizes an embedded filename from an encrypted header so it cannot perform
     * path traversal or contain illegal Windows filename characters.
     */
    public static String sanitizeFileName(String rawName, String fallback) {
        String safeFallback = (fallback == null || fallback.isBlank()) ? "decrypted_file" : fallback;
        if (rawName == null || rawName.isBlank()) {
            return safeFallback;
        }
        // Strip both Unix and Windows directory separators.
        String stripped = rawName;
        int lastSlash = Math.max(stripped.lastIndexOf('/'), stripped.lastIndexOf('\\'));
        if (lastSlash >= 0 && lastSlash < stripped.length() - 1) {
            stripped = stripped.substring(lastSlash + 1);
        } else if (lastSlash == stripped.length() - 1) {
            return safeFallback;
        }

        // Remove control characters and illegal filename characters.
        StringBuilder cleaned = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (c < 0x20 || "<>:\"/\\|?*".indexOf(c) >= 0) {
                cleaned.append('_');
            } else {
                cleaned.append(c);
            }
        }

        // Trim trailing dots/spaces (invalid on Windows).
        String result = cleaned.toString().trim();
        while (result.endsWith(".") || result.endsWith(" ")) {
            result = result.substring(0, result.length() - 1);
        }
        if (result.isEmpty() || result.equals(".") || result.equals("..")) {
            return safeFallback;
        }

        // Guard against Windows reserved device names (CON, PRN, NUL, COM1, etc.).
        int dot = result.indexOf('.');
        String baseUpper = (dot > 0 ? result.substring(0, dot) : result).toUpperCase(Locale.ROOT);
        if (WINDOWS_RESERVED_NAMES.contains(baseUpper)) {
            result = "_" + result;
        }

        // Limit length conservatively.
        if (result.length() > 200) {
            int extDot = result.lastIndexOf('.');
            if (extDot > 0 && result.length() - extDot <= 20) {
                String ext = result.substring(extDot);
                result = result.substring(0, 200 - ext.length()) + ext;
            } else {
                result = result.substring(0, 200);
            }
        }

        try {
            Paths.get(result);
            return result;
        } catch (InvalidPathException ex) {
            return safeFallback;
        }
    }

    /**
     * Checks whether two paths refer to the same file location.
     */
    public static boolean sameFilePath(Path a, Path b) {
        if (a == null || b == null) {
            return false;
        }
        Path normA = a.toAbsolutePath().normalize();
        Path normB = b.toAbsolutePath().normalize();
        if (normA.equals(normB)) {
            return true;
        }
        try {
            if (Files.exists(normA) && Files.exists(normB)) {
                return Files.isSameFile(normA, normB);
            }
        } catch (IOException ignored) {
            // Ignore and fall back to string comparison on Windows.
        }
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")
                && normA.toString().equalsIgnoreCase(normB.toString());
    }

    /**
     * Creates a temporary file in the same directory as the target output file
     * so that the final move is fast and atomic whenever supported.
     */
    public static Path createTempOutputFile(Path targetOutput) throws IOException {
        Path parent = targetOutput.toAbsolutePath().normalize().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        } else {
            parent = Paths.get(".").toAbsolutePath().normalize();
        }
        String suffix = Long.toUnsignedString(TEMP_RANDOM.nextLong(), 16);
        Path temp = parent.resolve(".sjf_" + suffix + ".tmp");
        while (Files.exists(temp)) {
            suffix = Long.toUnsignedString(TEMP_RANDOM.nextLong(), 16);
            temp = parent.resolve(".sjf_" + suffix + ".tmp");
        }
        return Files.createFile(temp);
    }

    /**
     * Moves a completed temporary file to the final destination.
     */
    public static void moveTempToTarget(Path tempFile, Path targetOutput) throws IOException {
        Path parent = targetOutput.toAbsolutePath().normalize().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try {
            Files.move(tempFile, targetOutput,
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ex) {
            Files.move(tempFile, targetOutput, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Deletes a file without throwing if it does not exist or cannot be removed.
     */
    public static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Best-effort cleanup.
        }
    }

    /**
     * Opens the directory containing the given file in the OS file explorer.
     */
    public static void openContainingFolder(Path file) throws IOException {
        if (file == null) {
            throw new IOException("No output file is available yet.");
        }
        Path target = file.toAbsolutePath().normalize();
        Path dir = Files.isDirectory(target) ? target : target.getParent();
        if (dir == null || !Files.exists(dir)) {
            throw new IOException("The output folder no longer exists: " + dir);
        }
        if (!Desktop.isDesktopSupported()) {
            throw new IOException("Opening folders automatically is not supported on this system.");
        }
        Desktop desktop = Desktop.getDesktop();
        if (!desktop.isSupported(Desktop.Action.OPEN)) {
            throw new IOException("Desktop open action is not supported on this system.");
        }
        desktop.open(dir.toFile());
    }
}
