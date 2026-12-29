import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.Timer;
import javax.swing.border.Border;
import javax.swing.border.EmptyBorder;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsEnvironment;
import java.awt.Image;
import java.awt.Insets;
import java.awt.RadialGradientPaint;
import java.awt.RenderingHints;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.geom.Arc2D;
import java.awt.geom.GeneralPath;
import java.awt.geom.Point2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Reusable themed Swing components, color palette, typography helpers,
 * and vector icons for Secure Java File.
 */
public final class UIComponents {

    // Theme Palette: Dark Navy / Deep Green background, Dark Grey cards, Emerald & Blue accents.
    public static final Color BG_NAVY = new Color(11, 18, 32);
    public static final Color BG_DEEP_GREEN = new Color(10, 36, 30);
    public static final Color CARD_BG = new Color(26, 34, 44);
    public static final Color CARD_ELEVATED = new Color(34, 44, 56);
    public static final Color CARD_BORDER = new Color(46, 62, 76);

    public static final Color INPUT_BG = new Color(15, 22, 31);
    public static final Color INPUT_BORDER = new Color(56, 74, 92);
    public static final Color INPUT_FOCUS_BORDER = new Color(16, 185, 129);

    public static final Color EMERALD = new Color(16, 185, 129);
    public static final Color EMERALD_HOVER = new Color(5, 150, 105);
    public static final Color EMERALD_PRESSED = new Color(4, 120, 87);
    public static final Color EMERALD_BRIGHT = new Color(52, 211, 153);

    public static final Color BLUE = new Color(37, 99, 235);
    public static final Color BLUE_HOVER = new Color(29, 78, 216);
    public static final Color BLUE_PRESSED = new Color(30, 64, 175);
    public static final Color BLUE_BRIGHT = new Color(96, 165, 250);

    public static final Color SLATE_BTN = new Color(44, 56, 70);
    public static final Color SLATE_BTN_HOVER = new Color(58, 74, 92);
    public static final Color SLATE_BTN_PRESSED = new Color(34, 44, 56);

    public static final Color DANGER = new Color(239, 68, 68);
    public static final Color DANGER_BRIGHT = new Color(248, 113, 113);
    public static final Color DANGER_BG = new Color(64, 22, 28);
    public static final Color DANGER_BORDER = new Color(127, 42, 52);

    public static final Color SUCCESS_BG = new Color(14, 48, 38);
    public static final Color SUCCESS_BORDER = new Color(22, 110, 84);

    public static final Color INFO_BG = new Color(20, 38, 64);
    public static final Color INFO_BORDER = new Color(42, 82, 134);

    public static final Color WARNING = new Color(251, 191, 36);
    public static final Color WARNING_BG = new Color(56, 42, 16);
    public static final Color WARNING_BORDER = new Color(128, 92, 28);

    public static final Color TEXT_WHITE = new Color(248, 250, 252);
    public static final Color TEXT_SECONDARY = new Color(203, 213, 225);
    public static final Color TEXT_MUTED = new Color(148, 163, 184);

    private static final String FONT_FAMILY = resolveFontFamily();

    private UIComponents() {
    }

    public enum IconKind {
        NONE, LOCK, UNLOCK, FOLDER, SAVE, RESET, CANCEL, EYE, EYE_OFF, HELP, OPEN_FOLDER
    }

    private static String resolveFontFamily() {
        try {
            Set<String> available = new HashSet<>(Arrays.asList(
                    GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames()
            ));
            for (String preferred : new String[]{"Segoe UI", "Inter", "SF Pro Text", "Liberation Sans", "DejaVu Sans"}) {
                if (available.contains(preferred)) {
                    return preferred;
                }
            }
        } catch (Throwable ignored) {
            // Headless or restricted environment fallback.
        }
        return Font.SANS_SERIF;
    }

    public static Font font(int style, float size) {
        return new Font(FONT_FAMILY, style, Math.round(size));
    }

    public static JLabel label(String text, int style, float size, Color color) {
        JLabel l = new JLabel(text);
        l.setFont(font(style, size));
        l.setForeground(color);
        return l;
    }

    /**
     * Smooth dark navy to deep green background panel with subtle ambient emerald glow.
     */
    public static class GradientPanel extends JPanel {
        public GradientPanel() {
            setOpaque(true);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
                int w = getWidth();
                int h = getHeight();
                GradientPaint base = new GradientPaint(0, 0, BG_NAVY, w, h, BG_DEEP_GREEN);
                g2.setPaint(base);
                g2.fillRect(0, 0, w, h);

                // Subtle top-left emerald glow for depth.
                float radius = Math.max(w, h) * 0.55f;
                if (radius > 0) {
                    RadialGradientPaint glow = new RadialGradientPaint(
                            new Point2D.Float(w * 0.14f, h * 0.08f),
                            radius,
                            new float[]{0f, 1f},
                            new Color[]{new Color(16, 185, 129, 28), new Color(16, 185, 129, 0)}
                    );
                    g2.setPaint(glow);
                    g2.fillRect(0, 0, w, h);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Dark grey rounded card container with subtle border.
     */
    public static class CardPanel extends JPanel {
        private final int arc;
        private Color backgroundColor = CARD_BG;
        private Color borderColor = CARD_BORDER;
        private boolean dashedBorder = false;

        public CardPanel(int arc, Insets padding) {
            this.arc = arc;
            setOpaque(false);
            if (padding != null) {
                setBorder(new EmptyBorder(padding));
            }
        }

        public CardPanel(Insets padding) {
            this(14, padding);
        }

        public void setCardColors(Color bg, Color border) {
            this.backgroundColor = bg;
            this.borderColor = border;
            repaint();
        }

        public void setDashedBorder(boolean dashed) {
            this.dashedBorder = dashed;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int w = getWidth();
                int h = getHeight();
                RoundRectangle2D rect = new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, arc, arc);
                g2.setColor(backgroundColor);
                g2.fill(rect);
                g2.setColor(borderColor);
                if (dashedBorder) {
                    g2.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND,
                            10f, new float[]{6f, 5f}, 0f));
                } else {
                    g2.setStroke(new BasicStroke(1f));
                }
                g2.draw(rect);
            } finally {
                g2.dispose();
            }
            super.paintComponent(g);
        }
    }

    /**
     * Custom painted rounded button that renders identically across Windows, macOS, and Linux.
     */
    public static class StyledButton extends JButton {
        private Color normalBg;
        private Color hoverBg;
        private Color pressedBg;
        private Color borderColor;
        private IconKind iconKind;
        private int arc = 10;

        public StyledButton(String text, Color normalBg, Color hoverBg, Color pressedBg, IconKind iconKind) {
            super(text);
            this.normalBg = normalBg;
            this.hoverBg = hoverBg;
            this.pressedBg = pressedBg;
            this.borderColor = new Color(255, 255, 255, 26);
            this.iconKind = iconKind == null ? IconKind.NONE : iconKind;

            setFont(font(Font.BOLD, 13.5f));
            setForeground(TEXT_WHITE);
            setContentAreaFilled(false);
            setBorderPainted(false);
            setFocusPainted(false);
            setOpaque(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setRolloverEnabled(true);
            setMargin(new Insets(10, 16, 10, 16));
        }

        public void setIconKind(IconKind iconKind) {
            this.iconKind = iconKind == null ? IconKind.NONE : iconKind;
            repaint();
        }

        public void setBorderColor(Color borderColor) {
            this.borderColor = borderColor;
            repaint();
        }

        public void setArc(int arc) {
            this.arc = arc;
            repaint();
        }

        @Override
        public Dimension getPreferredSize() {
            FontMetrics fm = getFontMetrics(getFont());
            String text = getText() == null ? "" : getText();
            int iconSpace = (iconKind != IconKind.NONE) ? (text.isEmpty() ? 18 : 24) : 0;
            Insets m = getMargin();
            int w = fm.stringWidth(text) + iconSpace + m.left + m.right;
            int h = Math.max(fm.getHeight(), 18) + m.top + m.bottom;
            return new Dimension(w, h);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int w = getWidth();
                int h = getHeight();
                Color bg;
                if (!isEnabled()) {
                    bg = new Color(normalBg.getRed(), normalBg.getGreen(), normalBg.getBlue(), 95);
                } else if (getModel().isPressed()) {
                    bg = pressedBg;
                } else if (getModel().isRollover()) {
                    bg = hoverBg;
                } else {
                    bg = normalBg;
                }

                RoundRectangle2D shape = new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, arc, arc);
                g2.setColor(bg);
                g2.fill(shape);

                if (isFocusOwner() && isEnabled()) {
                    g2.setColor(new Color(255, 255, 255, 140));
                    g2.setStroke(new BasicStroke(1.6f));
                } else {
                    g2.setColor(borderColor);
                    g2.setStroke(new BasicStroke(1f));
                }
                g2.draw(shape);

                Color fg = isEnabled() ? getForeground() : new Color(203, 213, 225, 120);
                g2.setColor(fg);
                g2.setFont(getFont());

                String text = getText() == null ? "" : getText();
                FontMetrics fm = g2.getFontMetrics();
                int textWidth = fm.stringWidth(text);
                int iconSize = 15;
                int gap = (iconKind != IconKind.NONE && !text.isEmpty()) ? 8 : 0;
                int contentWidth = (iconKind != IconKind.NONE ? iconSize : 0) + gap + textWidth;
                int startX = (w - contentWidth) / 2;

                if (iconKind != IconKind.NONE) {
                    int iconY = (h - iconSize) / 2;
                    drawVectorIcon(g2, iconKind, startX, iconY, iconSize, fg);
                    startX += iconSize + gap;
                }

                if (!text.isEmpty()) {
                    int textY = (h - fm.getHeight()) / 2 + fm.getAscent();
                    g2.drawString(text, startX, textY);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Rounded status pill with colored indicator dot.
     */
    public static class StatusBadge extends JPanel {
        private String text;
        private Color dotColor;
        private Color bgColor;
        private Color borderColor;

        public StatusBadge(String text, Color dotColor, Color bgColor, Color borderColor) {
            this.text = text;
            this.dotColor = dotColor;
            this.bgColor = bgColor;
            this.borderColor = borderColor;
            setOpaque(false);
            setFont(font(Font.BOLD, 11f));
        }

        public void update(String text, Color dotColor, Color bgColor, Color borderColor) {
            this.text = text;
            this.dotColor = dotColor;
            this.bgColor = bgColor;
            this.borderColor = borderColor;
            revalidate();
            repaint();
        }

        @Override
        public Dimension getPreferredSize() {
            FontMetrics fm = getFontMetrics(getFont());
            int w = fm.stringWidth(text == null ? "" : text) + 34;
            int h = 24;
            return new Dimension(w, h);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int w = getWidth();
                int h = getHeight();
                RoundRectangle2D pill = new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, h, h);
                g2.setColor(bgColor);
                g2.fill(pill);
                g2.setColor(borderColor);
                g2.setStroke(new BasicStroke(1f));
                g2.draw(pill);

                int dotSize = 7;
                g2.setColor(dotColor);
                g2.fillOval(11, (h - dotSize) / 2, dotSize, dotSize);

                g2.setFont(getFont());
                FontMetrics fm = g2.getFontMetrics();
                int textY = (h - fm.getHeight()) / 2 + fm.getAscent();
                g2.setColor(dotColor);
                g2.drawString(text, 23, textY);
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Segmented password strength indicator bar.
     */
    public static class StrengthBar extends JComponent {
        private PasswordValidator.Strength strength = PasswordValidator.Strength.EMPTY;

        public StrengthBar() {
            setPreferredSize(new Dimension(200, 8));
            setMinimumSize(new Dimension(120, 8));
            setOpaque(false);
        }

        public void setStrength(PasswordValidator.Strength strength) {
            this.strength = strength == null ? PasswordValidator.Strength.EMPTY : strength;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int w = getWidth();
                int h = getHeight();
                int segments = 4;
                int gap = 6;
                float segW = (w - (segments - 1) * gap) / (float) segments;

                int filled = switch (strength) {
                    case EMPTY -> 0;
                    case WEAK -> 1;
                    case FAIR -> 2;
                    case GOOD -> 3;
                    case STRONG -> 4;
                };
                Color activeColor = switch (strength) {
                    case EMPTY -> CARD_BORDER;
                    case WEAK -> DANGER;
                    case FAIR -> WARNING;
                    case GOOD -> BLUE_BRIGHT;
                    case STRONG -> EMERALD;
                };

                for (int i = 0; i < segments; i++) {
                    float x = i * (segW + gap);
                    RoundRectangle2D seg = new RoundRectangle2D.Float(x, 0, segW, h, h, h);
                    g2.setColor(i < filled ? activeColor : new Color(40, 52, 66));
                    g2.fill(seg);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Smooth modern progress bar supporting determinate percentage and animated indeterminate mode.
     */
    public static class ModernProgressBar extends JComponent {
        private int value = 0;
        private boolean indeterminate = false;
        private Color fillColor = EMERALD;
        private float shimmerPos = -0.35f;
        private final Timer animTimer;

        public ModernProgressBar() {
            setPreferredSize(new Dimension(240, 12));
            setMinimumSize(new Dimension(120, 10));
            setOpaque(false);
            animTimer = new Timer(25, e -> {
                shimmerPos += 0.025f;
                if (shimmerPos > 1.05f) {
                    shimmerPos = -0.35f;
                }
                repaint();
            });
        }

        public void setValue(int percent) {
            this.value = Math.max(0, Math.min(100, percent));
            repaint();
        }

        public int getValue() {
            return value;
        }

        public void setFillColor(Color fillColor) {
            this.fillColor = fillColor;
            repaint();
        }

        public void setIndeterminate(boolean indeterminate) {
            this.indeterminate = indeterminate;
            if (indeterminate) {
                if (!animTimer.isRunning()) {
                    shimmerPos = -0.35f;
                    animTimer.start();
                }
            } else {
                animTimer.stop();
            }
            repaint();
        }

        public void stopAnimation() {
            animTimer.stop();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int w = getWidth();
                int h = getHeight();
                RoundRectangle2D track = new RoundRectangle2D.Float(0, 0, w, h, h, h);
                g2.setColor(INPUT_BG);
                g2.fill(track);
                g2.setColor(CARD_BORDER);
                g2.draw(new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, h, h));

                g2.clip(track);
                if (indeterminate) {
                    float barW = w * 0.35f;
                    float x = shimmerPos * w;
                    GradientPaint gp = new GradientPaint(
                            x, 0, new Color(fillColor.getRed(), fillColor.getGreen(), fillColor.getBlue(), 40),
                            x + barW / 2f, 0, fillColor,
                            true
                    );
                    g2.setPaint(gp);
                    g2.fill(new RoundRectangle2D.Float(x, 0, barW, h, h, h));
                } else if (value > 0) {
                    float fillW = Math.max(h, (w * value) / 100f);
                    g2.setColor(fillColor);
                    g2.fill(new RoundRectangle2D.Float(0, 0, fillW, h, h, h));
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Vector shield logo rendered cleanly at any size.
     */
    public static class ShieldLogo extends JComponent {
        private final int size;

        public ShieldLogo(int size) {
            this.size = size;
            setPreferredSize(new Dimension(size, size));
            setMinimumSize(new Dimension(size, size));
            setMaximumSize(new Dimension(size, size));
            setOpaque(false);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                drawShieldBadge(g2, 0, 0, Math.min(getWidth(), getHeight()));
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Generates a crisp Image icon for the JFrame taskbar and title bar.
     */
    public static Image createAppIcon(int size) {
        BufferedImage img = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g2 = img.createGraphics();
        try {
            drawShieldBadge(g2, 0, 0, size);
        } finally {
            g2.dispose();
        }
        return img;
    }

    private static void drawShieldBadge(Graphics2D g2, int x, int y, int size) {
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        float s = size / 48f;
        g2.translate(x, y);

        // Rounded emerald badge background
        GradientPaint gp = new GradientPaint(0, 0, EMERALD_BRIGHT, size, size, new Color(5, 110, 82));
        g2.setPaint(gp);
        g2.fill(new RoundRectangle2D.Float(1 * s, 1 * s, 46 * s, 46 * s, 13 * s, 13 * s));

        // Inner shield silhouette
        GeneralPath shield = new GeneralPath();
        shield.moveTo(24 * s, 8 * s);
        shield.lineTo(36 * s, 12.5f * s);
        shield.lineTo(36 * s, 23 * s);
        shield.curveTo(36 * s, 31.5f * s, 30.5f * s, 36.8f * s, 24 * s, 39.5f * s);
        shield.curveTo(17.5f * s, 36.8f * s, 12 * s, 31.5f * s, 12 * s, 23 * s);
        shield.lineTo(12 * s, 12.5f * s);
        shield.closePath();

        g2.setColor(BG_NAVY);
        g2.fill(shield);

        // Lock inside shield
        g2.setColor(EMERALD_BRIGHT);
        g2.setStroke(new BasicStroke(2.3f * s, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g2.draw(new Arc2D.Float(19.5f * s, 16 * s, 9 * s, 9 * s, 0, 180, Arc2D.OPEN));
        g2.fill(new RoundRectangle2D.Float(17.8f * s, 21.2f * s, 12.4f * s, 9.8f * s, 2.5f * s, 2.5f * s));

        // Keyhole
        g2.setColor(BG_NAVY);
        g2.fillOval(Math.round(22.3f * s), Math.round(24.0f * s), Math.round(3.4f * s), Math.round(3.4f * s));
        g2.fillRect(Math.round(23.2f * s), Math.round(26.5f * s), Math.round(1.6f * s), Math.round(2.7f * s));
    }

    /**
     * Styles a JTextField with the dark theme and emerald focus highlight.
     */
    public static JTextField createStyledTextField(boolean editable) {
        JTextField field = new JTextField();
        field.setEditable(editable);
        styleInputField(field);
        return field;
    }

    /**
     * Styles a JPasswordField with the dark theme and emerald focus highlight.
     */
    public static JPasswordField createStyledPasswordField() {
        JPasswordField field = new JPasswordField();
        field.setEchoChar('\u2022');
        styleInputField(field);
        return field;
    }

    private static void styleInputField(JTextField field) {
        field.setBackground(INPUT_BG);
        field.setForeground(TEXT_WHITE);
        field.setCaretColor(EMERALD_BRIGHT);
        field.setSelectionColor(new Color(16, 185, 129, 100));
        field.setSelectedTextColor(TEXT_WHITE);
        field.setFont(font(Font.PLAIN, 13f));
        Border normal = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(INPUT_BORDER, 1, true),
                new EmptyBorder(8, 11, 8, 11)
        );
        Border focused = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(INPUT_FOCUS_BORDER, 1, true),
                new EmptyBorder(8, 11, 8, 11)
        );
        field.setBorder(normal);
        field.addFocusListener(new FocusAdapter() {
            @Override
            public void focusGained(FocusEvent e) {
                field.setBorder(focused);
            }

            @Override
            public void focusLost(FocusEvent e) {
                field.setBorder(normal);
            }
        });
    }

    private static void drawVectorIcon(Graphics2D g2, IconKind kind, int x, int y, int s, Color color) {
        Graphics2D g = (Graphics2D) g2.create();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(color);
            g.setStroke(new BasicStroke(1.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            float u = s / 16f;
            g.translate(x, y);

            switch (kind) {
                case LOCK -> {
                    g.draw(new Arc2D.Float(4.5f * u, 2f * u, 7f * u, 7f * u, 0, 180, Arc2D.OPEN));
                    g.draw(new RoundRectangle2D.Float(3f * u, 6.5f * u, 10f * u, 7.5f * u, 2f * u, 2f * u));
                    g.fillOval(Math.round(7f * u), Math.round(9.2f * u), Math.round(2f * u), Math.round(2f * u));
                }
                case UNLOCK -> {
                    g.draw(new Arc2D.Float(4.5f * u, 1.5f * u, 7f * u, 6.5f * u, 30, 150, Arc2D.OPEN));
                    g.drawLine(Math.round(4.5f * u), Math.round(4.8f * u), Math.round(4.5f * u), Math.round(6.5f * u));
                    g.draw(new RoundRectangle2D.Float(3f * u, 6.5f * u, 10f * u, 7.5f * u, 2f * u, 2f * u));
                    g.fillOval(Math.round(7f * u), Math.round(9.2f * u), Math.round(2f * u), Math.round(2f * u));
                }
                case FOLDER, OPEN_FOLDER -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(1.5f * u, 4f * u);
                    p.lineTo(6.2f * u, 4f * u);
                    p.lineTo(7.8f * u, 5.8f * u);
                    p.lineTo(14.5f * u, 5.8f * u);
                    p.lineTo(14.5f * u, 13f * u);
                    p.lineTo(1.5f * u, 13f * u);
                    p.closePath();
                    g.draw(p);
                }
                case SAVE -> {
                    g.draw(new RoundRectangle2D.Float(2.2f * u, 2.2f * u, 11.6f * u, 11.6f * u, 2f * u, 2f * u));
                    g.drawRect(Math.round(5f * u), Math.round(2.2f * u), Math.round(6f * u), Math.round(4f * u));
                    g.drawRect(Math.round(4.5f * u), Math.round(9f * u), Math.round(7f * u), Math.round(4.8f * u));
                }
                case RESET -> {
                    g.draw(new Arc2D.Float(2.5f * u, 2.5f * u, 11f * u, 11f * u, 40, 290, Arc2D.OPEN));
                    g.drawLine(Math.round(12f * u), Math.round(3f * u), Math.round(12.2f * u), Math.round(6.2f * u));
                    g.drawLine(Math.round(12.2f * u), Math.round(6.2f * u), Math.round(9f * u), Math.round(5.8f * u));
                }
                case CANCEL -> {
                    g.drawLine(Math.round(3.5f * u), Math.round(3.5f * u), Math.round(12.5f * u), Math.round(12.5f * u));
                    g.drawLine(Math.round(12.5f * u), Math.round(3.5f * u), Math.round(3.5f * u), Math.round(12.5f * u));
                }
                case EYE -> {
                    g.draw(new Arc2D.Float(1.5f * u, 3.8f * u, 13f * u, 8.4f * u, 0, 180, Arc2D.OPEN));
                    g.draw(new Arc2D.Float(1.5f * u, 3.8f * u, 13f * u, 8.4f * u, 180, 180, Arc2D.OPEN));
                    g.fillOval(Math.round(6.3f * u), Math.round(6.3f * u), Math.round(3.4f * u), Math.round(3.4f * u));
                }
                case EYE_OFF -> {
                    g.draw(new Arc2D.Float(1.5f * u, 3.8f * u, 13f * u, 8.4f * u, 0, 180, Arc2D.OPEN));
                    g.draw(new Arc2D.Float(1.5f * u, 3.8f * u, 13f * u, 8.4f * u, 180, 180, Arc2D.OPEN));
                    g.drawLine(Math.round(2.5f * u), Math.round(13f * u), Math.round(13.5f * u), Math.round(3f * u));
                }
                case HELP -> {
                    g.drawOval(Math.round(1.8f * u), Math.round(1.8f * u), Math.round(12.4f * u), Math.round(12.4f * u));
                    g.draw(new Arc2D.Float(5.6f * u, 4.4f * u, 4.8f * u, 4.4f * u, 180, -210, Arc2D.OPEN));
                    g.drawLine(Math.round(8f * u), Math.round(8.6f * u), Math.round(8f * u), Math.round(9.8f * u));
                    g.fillOval(Math.round(7.2f * u), Math.round(11.3f * u), Math.round(1.6f * u), Math.round(1.6f * u));
                }
                default -> {
                }
            }
        } finally {
            g.dispose();
        }
    }
}
