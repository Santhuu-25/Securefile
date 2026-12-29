import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Evaluates password strength and validates passwords before encryption
 * or decryption without ever storing passwords in plain text.
 */
public final class PasswordValidator {

    public static final int MIN_PASSWORD_LENGTH = 8;

    private static final Set<String> COMMON_WEAK_SUBSTRINGS = Set.of(
            "password", "qwerty", "123456", "12345678", "abcdef",
            "letmein", "welcome", "admin", "iloveyou", "passw0rd", "secret"
    );

    private PasswordValidator() {
    }

    public enum Strength {
        EMPTY("No Password", 0),
        WEAK("Weak", 25),
        FAIR("Fair", 50),
        GOOD("Good", 75),
        STRONG("Strong", 100);

        private final String label;
        private final int barValue;

        Strength(String label, int barValue) {
            this.label = label;
            this.barValue = barValue;
        }

        public String getLabel() {
            return label;
        }

        public int getBarValue() {
            return barValue;
        }
    }

    public record Evaluation(Strength strength, int score, String label, String feedback) {
    }

    public record ValidationResult(boolean valid, String message, boolean warningOnly) {
        public static ValidationResult ok() {
            return new ValidationResult(true, "", false);
        }

        public static ValidationResult warning(String message) {
            return new ValidationResult(true, message, true);
        }

        public static ValidationResult error(String message) {
            return new ValidationResult(false, message, false);
        }
    }

    /**
     * Evaluates password strength from a char array without creating long-lived Strings.
     */
    public static Evaluation evaluate(char[] password) {
        if (password == null || password.length == 0) {
            return new Evaluation(
                    Strength.EMPTY,
                    0,
                    Strength.EMPTY.getLabel(),
                    "Enter a strong passphrase (8+ characters with mixed types)."
            );
        }

        boolean hasLower = false;
        boolean hasUpper = false;
        boolean hasDigit = false;
        boolean hasSymbol = false;
        Set<Character> uniqueChars = new HashSet<>();

        for (char c : password) {
            uniqueChars.add(c);
            if (Character.isLowerCase(c)) {
                hasLower = true;
            } else if (Character.isUpperCase(c)) {
                hasUpper = true;
            } else if (Character.isDigit(c)) {
                hasDigit = true;
            } else if (!Character.isWhitespace(c)) {
                hasSymbol = true;
            }
        }

        int len = password.length;
        int score = 0;

        // Length score (up to 40 points)
        if (len >= 16) {
            score += 40;
        } else if (len >= 12) {
            score += 32;
        } else if (len >= 10) {
            score += 24;
        } else if (len >= 8) {
            score += 16;
        } else {
            score += Math.min(12, len * 2);
        }

        // Character variety score (up to 40 points)
        int variety = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
        score += variety * 10;

        // Uniqueness bonus (up to 20 points)
        double uniqueRatio = (double) uniqueChars.size() / len;
        if (len >= 8 && uniqueRatio >= 0.7) {
            score += 20;
        } else if (uniqueRatio >= 0.5) {
            score += 10;
        }

        // Penalties for repetitive patterns or very common words
        boolean commonPattern = containsCommonPattern(password);
        boolean allSame = uniqueChars.size() <= 2 && len >= 4;
        if (commonPattern) {
            score -= 25;
        }
        if (allSame) {
            score -= 30;
        }
        if (len < MIN_PASSWORD_LENGTH) {
            score = Math.min(score, 30);
        }

        score = Math.max(0, Math.min(100, score));

        Strength strength;
        if (score >= 80 && len >= 10) {
            strength = Strength.STRONG;
        } else if (score >= 60 && len >= 8) {
            strength = Strength.GOOD;
        } else if (score >= 38) {
            strength = Strength.FAIR;
        } else {
            strength = Strength.WEAK;
        }

        String feedback = buildFeedback(len, hasLower, hasUpper, hasDigit, hasSymbol, commonPattern, allSame, strength);
        return new Evaluation(strength, score, strength.getLabel(), feedback);
    }

    /**
     * Validates password and confirmation before encrypting a file.
     */
    public static ValidationResult validateForEncryption(char[] password, char[] confirmation) {
        if (password == null || password.length == 0) {
            return ValidationResult.error("Please enter a password to encrypt your file.");
        }
        if (isBlank(password)) {
            return ValidationResult.error("Password cannot contain only spaces.");
        }
        if (password.length < MIN_PASSWORD_LENGTH) {
            return ValidationResult.error(
                    "Password must be at least " + MIN_PASSWORD_LENGTH + " characters long for strong protection."
            );
        }
        if (confirmation == null || confirmation.length == 0) {
            return ValidationResult.error("Please confirm your password by entering it again.");
        }
        if (!constantTimeEquals(password, confirmation)) {
            return ValidationResult.error("The password and confirmation password do not match.");
        }
        Evaluation eval = evaluate(password);
        if (eval.strength() == Strength.WEAK) {
            return ValidationResult.warning(
                    "Your password is rated Weak. " + eval.feedback() + "\n\nDo you want to continue anyway?"
            );
        }
        return ValidationResult.ok();
    }

    /**
     * Validates password before decrypting a file.
     */
    public static ValidationResult validateForDecryption(char[] password) {
        if (password == null || password.length == 0) {
            return ValidationResult.error("Please enter the original password used to encrypt this file.");
        }
        return ValidationResult.ok();
    }

    /**
     * Compares two char arrays in constant time to avoid timing side channels.
     */
    public static boolean constantTimeEquals(char[] a, char[] b) {
        if (a == null || b == null) {
            return false;
        }
        int diff = a.length ^ b.length;
        int minLen = Math.min(a.length, b.length);
        for (int i = 0; i < minLen; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }

    /**
     * Securely overwrites sensitive character arrays in memory.
     */
    public static void clear(char[] value) {
        if (value != null) {
            Arrays.fill(value, '\0');
        }
    }

    private static boolean isBlank(char[] chars) {
        for (char c : chars) {
            if (!Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    private static boolean containsCommonPattern(char[] password) {
        // Use a short-lived local buffer for lowercase comparison and zero it after.
        char[] lower = new char[password.length];
        try {
            for (int i = 0; i < password.length; i++) {
                lower[i] = Character.toLowerCase(password[i]);
            }
            String candidate = new String(lower);
            for (String pattern : COMMON_WEAK_SUBSTRINGS) {
                if (candidate.contains(pattern)) {
                    return true;
                }
            }
            return hasSequentialRun(lower, 4);
        } finally {
            Arrays.fill(lower, '\0');
        }
    }

    private static boolean hasSequentialRun(char[] lower, int minRun) {
        if (lower.length < minRun) {
            return false;
        }
        int asc = 1;
        int desc = 1;
        for (int i = 1; i < lower.length; i++) {
            int delta = lower[i] - lower[i - 1];
            if (delta == 1) {
                asc++;
                desc = 1;
            } else if (delta == -1) {
                desc++;
                asc = 1;
            } else {
                asc = 1;
                desc = 1;
            }
            if (asc >= minRun || desc >= minRun) {
                return true;
            }
        }
        return false;
    }

    private static String buildFeedback(
            int len,
            boolean hasLower,
            boolean hasUpper,
            boolean hasDigit,
            boolean hasSymbol,
            boolean commonPattern,
            boolean allSame,
            Strength strength
    ) {
        if (strength == Strength.STRONG) {
            return "Excellent password! Remember to store it somewhere safe.";
        }
        if (allSame) {
            return "Avoid repeating the same characters.";
        }
        if (commonPattern) {
            return "Avoid common words or sequences (like '1234' or 'password').";
        }
        if (len < MIN_PASSWORD_LENGTH) {
            return "Use at least " + MIN_PASSWORD_LENGTH + " characters (" + (MIN_PASSWORD_LENGTH - len) + " more needed).";
        }
        if (!hasUpper) {
            return "Tip: Add uppercase letters (A-Z) to strengthen your password.";
        }
        if (!hasLower) {
            return "Tip: Add lowercase letters (a-z) to strengthen your password.";
        }
        if (!hasDigit) {
            return "Tip: Add numbers (0-9) to strengthen your password.";
        }
        if (!hasSymbol) {
            return "Tip: Add a symbol (!@#$%^&*) for maximum strength.";
        }
        return "Tip: Increase length to 12+ characters for a Strong rating.";
    }
}
