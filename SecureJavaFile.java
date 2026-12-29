import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.TransferHandler;
import javax.swing.UIManager;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.datatransfer.DataFlavor;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * SECURE JAVA FILE — Modern Desktop File Encryption & Decryption Utility.
 * Built with 100% Java (Swing + Java Cryptography Architecture).
 *
 * Security Stack:
 * - AES-256-GCM authenticated encryption
 * - PBKDF2WithHmacSHA256 key derivation (210,000 iterations)
 * - Unique SecureRandom salt and nonce per file
 */
public class SecureJavaFile extends JFrame {

    private static final String APP_TITLE = "SECURE JAVA FILE";
    private static final String APP_SUBTITLE = "Protect Your Files with Advanced Encryption.";

    // File selection controls
    private final JTextField inputFileField = UIComponents.createStyledTextField(false);
    private final JTextField outputFileField = UIComponents.createStyledTextField(false);
    private final JLabel selectedNameValue = UIComponents.label("No file selected", Font.BOLD, 12.5f, UIComponents.TEXT_WHITE);
    private final JLabel selectedSizeValue = UIComponents.label("\u2014", Font.BOLD, 12.5f, UIComponents.TEXT_WHITE);
    private final JLabel selectedTypeValue = UIComponents.label("\u2014", Font.BOLD, 12.5f, UIComponents.TEXT_WHITE);
    private final UIComponents.StatusBadge fileTypeBadge = new UIComponents.StatusBadge(
            "NO FILE", UIComponents.TEXT_MUTED, UIComponents.INPUT_BG, UIComponents.CARD_BORDER
    );
    private final JLabel fileHintLabel = UIComponents.label(
            "Tip: Browse or drag & drop any file here to encrypt or decrypt it.",
            Font.PLAIN, 11.5f, UIComponents.TEXT_MUTED
    );

    // Password controls
    private final JPasswordField passwordField = UIComponents.createStyledPasswordField();
    private final JPasswordField confirmPasswordField = UIComponents.createStyledPasswordField();
    private final UIComponents.StyledButton showHideButton = new UIComponents.StyledButton(
            "Show", UIComponents.SLATE_BTN, UIComponents.SLATE_BTN_HOVER, UIComponents.SLATE_BTN_PRESSED,
            UIComponents.IconKind.EYE
    );
    private final UIComponents.StrengthBar strengthBar = new UIComponents.StrengthBar();
    private final JLabel strengthLabel = UIComponents.label("No Password", Font.BOLD, 11.5f, UIComponents.TEXT_MUTED);
    private final JLabel strengthFeedbackLabel = UIComponents.label(
            "Enter a strong password (8+ characters with mixed types).",
            Font.PLAIN, 11.2f, UIComponents.TEXT_MUTED
    );

    // Action controls
    private final UIComponents.StyledButton browseButton = new UIComponents.StyledButton(
            "Browse...", UIComponents.SLATE_BTN, UIComponents.SLATE_BTN_HOVER, UIComponents.SLATE_BTN_PRESSED,
            UIComponents.IconKind.FOLDER
    );
    private final UIComponents.StyledButton saveAsButton = new UIComponents.StyledButton(
            "Save As...", UIComponents.SLATE_BTN, UIComponents.SLATE_BTN_HOVER, UIComponents.SLATE_BTN_PRESSED,
            UIComponents.IconKind.SAVE
    );
    private final UIComponents.StyledButton encryptButton = new UIComponents.StyledButton(
            "Encrypt File", UIComponents.EMERALD, UIComponents.EMERALD_HOVER, UIComponents.EMERALD_PRESSED,
            UIComponents.IconKind.LOCK
    );
    private final UIComponents.StyledButton decryptButton = new UIComponents.StyledButton(
            "Decrypt File", UIComponents.BLUE, UIComponents.BLUE_HOVER, UIComponents.BLUE_PRESSED,
            UIComponents.IconKind.UNLOCK
    );
    private final UIComponents.StyledButton cancelButton = new UIComponents.StyledButton(
            "Cancel", UIComponents.SLATE_BTN, UIComponents.DANGER, UIComponents.DANGER_BG,
            UIComponents.IconKind.CANCEL
    );
    private final UIComponents.StyledButton resetButton = new UIComponents.StyledButton(
            "Reset", UIComponents.SLATE_BTN, UIComponents.SLATE_BTN_HOVER, UIComponents.SLATE_BTN_PRESSED,
            UIComponents.IconKind.RESET
    );
    private final UIComponents.StyledButton openFolderButton = new UIComponents.StyledButton(
            "Open Output Folder", UIComponents.SLATE_BTN, UIComponents.SLATE_BTN_HOVER, UIComponents.SLATE_BTN_PRESSED,
            UIComponents.IconKind.OPEN_FOLDER
    );
    private final UIComponents.ModernProgressBar progressBar = new UIComponents.ModernProgressBar();
    private final JLabel progressStageLabel = UIComponents.label(
            "Ready to protect your files.", Font.PLAIN, 12f, UIComponents.TEXT_SECONDARY
    );
    private final JLabel progressPercentLabel = UIComponents.label("0%", Font.BOLD, 12f, UIComponents.EMERALD_BRIGHT);

    // Result Dashboard controls
    private final UIComponents.StatusBadge resultStatusBadge = new UIComponents.StatusBadge(
            "READY", UIComponents.EMERALD_BRIGHT, UIComponents.SUCCESS_BG, UIComponents.SUCCESS_BORDER
    );
    private final JLabel dashOperation = valueLabel("\u2014");
    private final JLabel dashOriginalFile = valueLabel("\u2014");
    private final JLabel dashOutputFile = valueLabel("\u2014");
    private final JLabel dashSizeChange = valueLabel("\u2014");
    private final JLabel dashAlgorithm = valueLabel("AES-256-GCM / PBKDF2-SHA256");
    private final JLabel dashDuration = valueLabel("\u2014");
    private final JLabel dashIntegrity = valueLabel("Awaiting operation");
    private final UIComponents.CardPanel messageBox = new UIComponents.CardPanel(10, new Insets(12, 14, 12, 14));
    private final JTextArea messageText = new JTextArea(
            "Select a file, enter your password, and choose Encrypt File or Decrypt File. "
                    + "Detailed results and safety checks will appear here."
    );

    // State
    private FileManager.FileInfo selectedFileInfo;
    private Path lastOutputFile;
    private boolean passwordsVisible = false;
    private boolean operationRunning = false;
    private boolean customOutputChosen = false;
    private File lastDirectory;
    private CryptoWorker activeWorker;
    private final AtomicBoolean cancelRequested = new AtomicBoolean(false);

    public SecureJavaFile() {
        super(APP_TITLE + " \u2014 AES-256 File Encryption Utility");
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        setIconImage(UIComponents.createAppIcon(64));
        setMinimumSize(new Dimension(900, 660));
        setSize(1080, 760);
        setLocationRelativeTo(null);

        addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosing(java.awt.event.WindowEvent e) {
                if (operationRunning) {
                    int choice = JOptionPane.showConfirmDialog(
                            SecureJavaFile.this,
                            "An encryption or decryption operation is still running.\nCancel it and exit?",
                            "Operation in Progress",
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE
                    );
                    if (choice != JOptionPane.YES_OPTION) {
                        return;
                    }
                    cancelActiveOperation();
                }
                progressBar.stopAnimation();
                clearPasswordFields();
                dispose();
                System.exit(0);
            }
        });

        buildUI();
        configureTooltips();
        configureDragAndDrop();
        bindEvents();
        updateActionButtonsState();
    }

    private void buildUI() {
        UIComponents.GradientPanel root = new UIComponents.GradientPanel();
        root.setLayout(new BorderLayout(0, 14));
        root.setBorder(new EmptyBorder(18, 22, 14, 22));
        setContentPane(root);

        root.add(buildHeader(), BorderLayout.NORTH);

        JPanel grid = new JPanel(new GridBagLayout());
        grid.setOpaque(false);

        GridBagConstraints gc = new GridBagConstraints();
        gc.gridy = 0;
        gc.fill = GridBagConstraints.BOTH;
        gc.weighty = 1.0;

        // Left column: Workflow cards
        JPanel leftCol = new JPanel();
        leftCol.setOpaque(false);
        leftCol.setLayout(new BoxLayout(leftCol, BoxLayout.Y_AXIS));
        leftCol.add(buildFileSelectionCard());
        leftCol.add(Box.createVerticalStrut(12));
        leftCol.add(buildPasswordCard());
        leftCol.add(Box.createVerticalStrut(12));
        leftCol.add(buildActionsCard());
        leftCol.add(Box.createVerticalGlue());

        gc.gridx = 0;
        gc.weightx = 0.58;
        gc.insets = new Insets(0, 0, 0, 10);
        grid.add(leftCol, gc);

        // Right column: Result Dashboard & Quick Guide
        JPanel rightCol = new JPanel();
        rightCol.setOpaque(false);
        rightCol.setLayout(new BoxLayout(rightCol, BoxLayout.Y_AXIS));
        rightCol.add(buildDashboardCard());
        rightCol.add(Box.createVerticalStrut(12));
        rightCol.add(buildQuickGuideCard());
        rightCol.add(Box.createVerticalGlue());

        gc.gridx = 1;
        gc.weightx = 0.42;
        gc.insets = new Insets(0, 4, 0, 0);
        grid.add(rightCol, gc);

        JScrollPane scrollPane = new JScrollPane(grid);
        scrollPane.setOpaque(false);
        scrollPane.getViewport().setOpaque(false);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());
        scrollPane.getVerticalScrollBar().setUnitIncrement(16);
        scrollPane.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        root.add(scrollPane, BorderLayout.CENTER);

        root.add(buildFooter(), BorderLayout.SOUTH);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout(16, 0));
        header.setOpaque(false);

        JPanel brand = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
        brand.setOpaque(false);
        brand.add(new UIComponents.ShieldLogo(44));

        JPanel titles = new JPanel();
        titles.setOpaque(false);
        titles.setLayout(new BoxLayout(titles, BoxLayout.Y_AXIS));
        JLabel title = UIComponents.label(APP_TITLE, Font.BOLD, 24f, UIComponents.TEXT_WHITE);
        JLabel subtitle = UIComponents.label(APP_SUBTITLE, Font.PLAIN, 13f, UIComponents.EMERALD_BRIGHT);
        titles.add(title);
        titles.add(Box.createVerticalStrut(1));
        titles.add(subtitle);
        brand.add(titles);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 4));
        right.setOpaque(false);
        UIComponents.StatusBadge cryptoBadge = new UIComponents.StatusBadge(
                "AES-256-GCM \u2022 PBKDF2",
                UIComponents.EMERALD_BRIGHT,
                new Color(14, 48, 38, 220),
                UIComponents.SUCCESS_BORDER
        );
        UIComponents.StyledButton helpBtn = new UIComponents.StyledButton(
                "User Guide",
                UIComponents.SLATE_BTN,
                UIComponents.SLATE_BTN_HOVER,
                UIComponents.SLATE_BTN_PRESSED,
                UIComponents.IconKind.HELP
        );
        helpBtn.setMargin(new Insets(7, 13, 7, 13));
        helpBtn.setFont(UIComponents.font(Font.BOLD, 12f));
        helpBtn.setToolTipText("View step-by-step instructions and security details.");
        helpBtn.addActionListener(e -> showHelpDialog());

        right.add(cryptoBadge);
        right.add(helpBtn);

        header.add(brand, BorderLayout.WEST);
        header.add(right, BorderLayout.EAST);
        return header;
    }

    private UIComponents.CardPanel buildFileSelectionCard() {
        UIComponents.CardPanel card = new UIComponents.CardPanel(new Insets(16, 18, 16, 18));
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setAlignmentX(LEFT_ALIGNMENT);

        JPanel titleRow = new JPanel(new BorderLayout(8, 0));
        titleRow.setOpaque(false);
        titleRow.setAlignmentX(LEFT_ALIGNMENT);
        titleRow.add(sectionTitle("1. File Selection"), BorderLayout.WEST);
        titleRow.add(fileTypeBadge, BorderLayout.EAST);
        card.add(titleRow);
        card.add(Box.createVerticalStrut(10));

        // Input file chooser row
        JPanel inputRow = new JPanel(new BorderLayout(8, 0));
        inputRow.setOpaque(false);
        inputRow.setAlignmentX(LEFT_ALIGNMENT);
        inputFileField.setText("No file selected yet...");
        inputFileField.setForeground(UIComponents.TEXT_MUTED);
        browseButton.setMargin(new Insets(8, 14, 8, 14));
        inputRow.add(inputFileField, BorderLayout.CENTER);
        inputRow.add(browseButton, BorderLayout.EAST);
        card.add(inputRow);
        card.add(Box.createVerticalStrut(10));

        // File metadata tiles (Name / Size / Type)
        JPanel infoGrid = new JPanel(new GridLayout(1, 3, 8, 0));
        infoGrid.setOpaque(false);
        infoGrid.setAlignmentX(LEFT_ALIGNMENT);
        infoGrid.add(createInfoTile("FILE NAME", selectedNameValue));
        infoGrid.add(createInfoTile("FILE SIZE", selectedSizeValue));
        infoGrid.add(createInfoTile("FILE TYPE", selectedTypeValue));
        card.add(infoGrid);
        card.add(Box.createVerticalStrut(12));

        // Output destination row
        JLabel outLabel = UIComponents.label("Save Output To:", Font.BOLD, 12f, UIComponents.TEXT_SECONDARY);
        outLabel.setAlignmentX(LEFT_ALIGNMENT);
        card.add(outLabel);
        card.add(Box.createVerticalStrut(5));

        JPanel outputRow = new JPanel(new BorderLayout(8, 0));
        outputRow.setOpaque(false);
        outputRow.setAlignmentX(LEFT_ALIGNMENT);
        outputFileField.setText("Output path is suggested automatically...");
        outputFileField.setForeground(UIComponents.TEXT_MUTED);
        saveAsButton.setMargin(new Insets(8, 14, 8, 14));
        outputRow.add(outputFileField, BorderLayout.CENTER);
        outputRow.add(saveAsButton, BorderLayout.EAST);
        card.add(outputRow);
        card.add(Box.createVerticalStrut(7));

        fileHintLabel.setAlignmentX(LEFT_ALIGNMENT);
        card.add(fileHintLabel);

        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, card.getPreferredSize().height + 30));
        return card;
    }

    private JPanel createInfoTile(String caption, JLabel value) {
        UIComponents.CardPanel tile = new UIComponents.CardPanel(9, new Insets(8, 10, 8, 10));
        tile.setCardColors(UIComponents.INPUT_BG, UIComponents.CARD_BORDER);
        tile.setLayout(new BoxLayout(tile, BoxLayout.Y_AXIS));
        JLabel cap = UIComponents.label(caption, Font.BOLD, 9.8f, UIComponents.TEXT_MUTED);
        cap.setAlignmentX(LEFT_ALIGNMENT);
        value.setAlignmentX(LEFT_ALIGNMENT);
        tile.add(cap);
        tile.add(Box.createVerticalStrut(3));
        tile.add(value);
        return tile;
    }

    private UIComponents.CardPanel buildPasswordCard() {
        UIComponents.CardPanel card = new UIComponents.CardPanel(new Insets(16, 18, 16, 18));
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setAlignmentX(LEFT_ALIGNMENT);

        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.setOpaque(false);
        header.setAlignmentX(LEFT_ALIGNMENT);
        header.add(sectionTitle("2. Password Security"), BorderLayout.WEST);
        showHideButton.setMargin(new Insets(6, 12, 6, 12));
        showHideButton.setFont(UIComponents.font(Font.BOLD, 11.8f));
        header.add(showHideButton, BorderLayout.EAST);
        card.add(header);
        card.add(Box.createVerticalStrut(10));

        JPanel fields = new JPanel(new GridLayout(1, 2, 12, 0));
        fields.setOpaque(false);
        fields.setAlignmentX(LEFT_ALIGNMENT);

        JPanel pCol = new JPanel();
        pCol.setOpaque(false);
        pCol.setLayout(new BoxLayout(pCol, BoxLayout.Y_AXIS));
        JLabel pwLbl = UIComponents.label("Password", Font.BOLD, 12f, UIComponents.TEXT_SECONDARY);
        pwLbl.setAlignmentX(LEFT_ALIGNMENT);
        passwordField.setAlignmentX(LEFT_ALIGNMENT);
        pCol.add(pwLbl);
        pCol.add(Box.createVerticalStrut(5));
        pCol.add(passwordField);

        JPanel cCol = new JPanel();
        cCol.setOpaque(false);
        cCol.setLayout(new BoxLayout(cCol, BoxLayout.Y_AXIS));
        JLabel cfLbl = UIComponents.label("Confirm Password (Encryption only)", Font.BOLD, 12f, UIComponents.TEXT_SECONDARY);
        cfLbl.setAlignmentX(LEFT_ALIGNMENT);
        confirmPasswordField.setAlignmentX(LEFT_ALIGNMENT);
        cCol.add(cfLbl);
        cCol.add(Box.createVerticalStrut(5));
        cCol.add(confirmPasswordField);

        fields.add(pCol);
        fields.add(cCol);
        card.add(fields);
        card.add(Box.createVerticalStrut(11));

        // Password strength row
        JPanel strengthHeader = new JPanel(new BorderLayout(8, 0));
        strengthHeader.setOpaque(false);
        strengthHeader.setAlignmentX(LEFT_ALIGNMENT);
        strengthHeader.add(
                UIComponents.label("Password Strength:", Font.PLAIN, 11.5f, UIComponents.TEXT_SECONDARY),
                BorderLayout.WEST
        );
        strengthHeader.add(strengthLabel, BorderLayout.EAST);
        card.add(strengthHeader);
        card.add(Box.createVerticalStrut(5));

        strengthBar.setAlignmentX(LEFT_ALIGNMENT);
        strengthBar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 8));
        card.add(strengthBar);
        card.add(Box.createVerticalStrut(5));

        strengthFeedbackLabel.setAlignmentX(LEFT_ALIGNMENT);
        card.add(strengthFeedbackLabel);
        card.add(Box.createVerticalStrut(7));

        JLabel warn = UIComponents.label(
                "Note: Your password is never saved. Keep it safe \u2014 lost passwords cannot be recovered.",
                Font.PLAIN, 11.2f, UIComponents.WARNING
        );
        warn.setAlignmentX(LEFT_ALIGNMENT);
        card.add(warn);

        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, card.getPreferredSize().height + 30));
        return card;
    }

    private UIComponents.CardPanel buildActionsCard() {
        UIComponents.CardPanel card = new UIComponents.CardPanel(new Insets(16, 18, 16, 18));
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setAlignmentX(LEFT_ALIGNMENT);

        JLabel heading = sectionTitle("3. Run Encryption or Decryption");
        heading.setAlignmentX(LEFT_ALIGNMENT);
        card.add(heading);
        card.add(Box.createVerticalStrut(12));

        JPanel primaryRow = new JPanel(new GridLayout(1, 2, 12, 0));
        primaryRow.setOpaque(false);
        primaryRow.setAlignmentX(LEFT_ALIGNMENT);
        encryptButton.setFont(UIComponents.font(Font.BOLD, 14.5f));
        decryptButton.setFont(UIComponents.font(Font.BOLD, 14.5f));
        encryptButton.setMargin(new Insets(12, 16, 12, 16));
        decryptButton.setMargin(new Insets(12, 16, 12, 16));
        primaryRow.add(encryptButton);
        primaryRow.add(decryptButton);
        card.add(primaryRow);
        card.add(Box.createVerticalStrut(10));

        JPanel utilityRow = new JPanel(new GridLayout(1, 2, 12, 0));
        utilityRow.setOpaque(false);
        utilityRow.setAlignmentX(LEFT_ALIGNMENT);
        cancelButton.setMargin(new Insets(8, 12, 8, 12));
        resetButton.setMargin(new Insets(8, 12, 8, 12));
        cancelButton.setFont(UIComponents.font(Font.BOLD, 12.2f));
        resetButton.setFont(UIComponents.font(Font.BOLD, 12.2f));
        utilityRow.add(cancelButton);
        utilityRow.add(resetButton);
        card.add(utilityRow);
        card.add(Box.createVerticalStrut(14));

        JPanel progRow = new JPanel(new BorderLayout(8, 0));
        progRow.setOpaque(false);
        progRow.setAlignmentX(LEFT_ALIGNMENT);
        progRow.add(progressStageLabel, BorderLayout.WEST);
        progRow.add(progressPercentLabel, BorderLayout.EAST);
        card.add(progRow);
        card.add(Box.createVerticalStrut(6));

        progressBar.setAlignmentX(LEFT_ALIGNMENT);
        progressBar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 12));
        card.add(progressBar);

        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, card.getPreferredSize().height + 24));
        return card;
    }

    private UIComponents.CardPanel buildDashboardCard() {
        UIComponents.CardPanel card = new UIComponents.CardPanel(new Insets(16, 18, 16, 18));
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setAlignmentX(LEFT_ALIGNMENT);

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setOpaque(false);
        top.setAlignmentX(LEFT_ALIGNMENT);
        top.add(sectionTitle("Result Dashboard"), BorderLayout.WEST);
        top.add(resultStatusBadge, BorderLayout.EAST);
        card.add(top);
        card.add(Box.createVerticalStrut(12));

        UIComponents.CardPanel rowsCard = new UIComponents.CardPanel(10, new Insets(10, 14, 10, 14));
        rowsCard.setCardColors(UIComponents.INPUT_BG, UIComponents.CARD_BORDER);
        rowsCard.setLayout(new GridBagLayout());
        rowsCard.setAlignmentX(LEFT_ALIGNMENT);

        addDashRow(rowsCard, 0, "Operation", dashOperation);
        addDashRow(rowsCard, 1, "Original File", dashOriginalFile);
        addDashRow(rowsCard, 2, "Output File", dashOutputFile);
        addDashRow(rowsCard, 3, "File Size", dashSizeChange);
        addDashRow(rowsCard, 4, "Encryption", dashAlgorithm);
        addDashRow(rowsCard, 5, "Duration", dashDuration);
        addDashRow(rowsCard, 6, "Integrity", dashIntegrity);
        card.add(rowsCard);
        card.add(Box.createVerticalStrut(12));

        // Status / Message box
        messageBox.setCardColors(UIComponents.INFO_BG, UIComponents.INFO_BORDER);
        messageBox.setLayout(new BorderLayout());
        messageBox.setAlignmentX(LEFT_ALIGNMENT);

        messageText.setEditable(false);
        messageText.setFocusable(false);
        messageText.setOpaque(false);
        messageText.setLineWrap(true);
        messageText.setWrapStyleWord(true);
        messageText.setFont(UIComponents.font(Font.PLAIN, 12.2f));
        messageText.setForeground(UIComponents.TEXT_SECONDARY);
        messageText.setRows(4);
        messageBox.add(messageText, BorderLayout.CENTER);
        card.add(messageBox);
        card.add(Box.createVerticalStrut(12));

        openFolderButton.setAlignmentX(LEFT_ALIGNMENT);
        openFolderButton.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        openFolderButton.setEnabled(false);
        card.add(openFolderButton);

        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, card.getPreferredSize().height + 36));
        return card;
    }

    private void addDashRow(JPanel container, int row, String labelText, JLabel valueLabel) {
        GridBagConstraints gc = new GridBagConstraints();
        gc.gridy = row;
        gc.insets = new Insets(row == 0 ? 1 : 5, 0, row == 6 ? 1 : 5, 8);
        gc.anchor = GridBagConstraints.WEST;

        gc.gridx = 0;
        gc.weightx = 0.0;
        gc.fill = GridBagConstraints.NONE;
        JLabel key = UIComponents.label(labelText + ":", Font.PLAIN, 11.8f, UIComponents.TEXT_MUTED);
        key.setPreferredSize(new Dimension(88, 18));
        container.add(key, gc);

        gc.gridx = 1;
        gc.weightx = 1.0;
        gc.fill = GridBagConstraints.HORIZONTAL;
        gc.insets = new Insets(row == 0 ? 1 : 5, 4, row == 6 ? 1 : 5, 0);
        container.add(valueLabel, gc);
    }

    private UIComponents.CardPanel buildQuickGuideCard() {
        UIComponents.CardPanel card = new UIComponents.CardPanel(new Insets(14, 18, 14, 18));
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setAlignmentX(LEFT_ALIGNMENT);

        JLabel title = sectionTitle("Quick Start & Security");
        title.setAlignmentX(LEFT_ALIGNMENT);
        card.add(title);
        card.add(Box.createVerticalStrut(8));

        String[] lines = {
                "1. Browse or drop any file into the File Selection card.",
                "2. Enter a strong password (confirm it when encrypting).",
                "3. Click Encrypt File to create a protected .sjf copy.",
                "4. To restore, select the .sjf file, enter the password, and click Decrypt File."
        };
        for (String line : lines) {
            JLabel lbl = UIComponents.label(line, Font.PLAIN, 11.6f, UIComponents.TEXT_SECONDARY);
            lbl.setAlignmentX(LEFT_ALIGNMENT);
            card.add(lbl);
            card.add(Box.createVerticalStrut(4));
        }

        card.add(Box.createVerticalStrut(4));
        JLabel badgeLine = UIComponents.label(
                "\u2713 Unique random salt & nonce   \u2713 Tamper detection   \u2713 Safe temp writes",
                Font.BOLD, 11f, UIComponents.EMERALD_BRIGHT
        );
        badgeLine.setAlignmentX(LEFT_ALIGNMENT);
        card.add(badgeLine);

        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, card.getPreferredSize().height + 24));
        return card;
    }

    private JPanel buildFooter() {
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        JLabel left = UIComponents.label(
                "100% Pure Java \u2022 Offline Desktop Utility \u2022 No data leaves your computer.",
                Font.PLAIN, 11.2f, UIComponents.TEXT_MUTED
        );
        JLabel right = UIComponents.label(
                "Format: SJF2 (Streaming AES-256-GCM) \u2022 Legacy SJF1 supported",
                Font.PLAIN, 11.2f, UIComponents.TEXT_MUTED
        );
        right.setHorizontalAlignment(SwingConstants.RIGHT);
        footer.add(left, BorderLayout.WEST);
        footer.add(right, BorderLayout.EAST);
        return footer;
    }

    private JLabel sectionTitle(String text) {
        return UIComponents.label(text, Font.BOLD, 15f, UIComponents.TEXT_WHITE);
    }

    private static JLabel valueLabel(String text) {
        return UIComponents.label(text, Font.BOLD, 12f, UIComponents.TEXT_WHITE);
    }

    private void configureTooltips() {
        browseButton.setToolTipText("Select a file to encrypt or an encrypted .sjf file to decrypt.");
        saveAsButton.setToolTipText("Choose a custom folder and filename for the output file.");
        inputFileField.setToolTipText("Shows the currently selected input file path.");
        outputFileField.setToolTipText("Shows where the encrypted or decrypted output will be saved.");
        passwordField.setToolTipText("Enter your encryption or decryption password (at least 8 characters for encryption).");
        confirmPasswordField.setToolTipText("Re-enter the password to avoid typos. Only needed when encrypting.");
        showHideButton.setToolTipText("Show or hide typed password characters.");
        encryptButton.setToolTipText("Encrypt the selected file using AES-256-GCM and save it as a .sjf file.");
        decryptButton.setToolTipText("Decrypt a .sjf encrypted file using the original password.");
        cancelButton.setToolTipText("Safely cancel the running encryption or decryption task.");
        resetButton.setToolTipText("Clear all selected files, passwords, and dashboard results.");
        openFolderButton.setToolTipText("Open the folder containing the last saved output file.");
    }

    private void configureDragAndDrop() {
        TransferHandler dropHandler = new TransferHandler() {
            @Override
            public boolean canImport(TransferSupport support) {
                return !operationRunning && support.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
            }

            @Override
            @SuppressWarnings("unchecked")
            public boolean importData(TransferSupport support) {
                if (!canImport(support)) {
                    return false;
                }
                try {
                    List<File> files = (List<File>) support.getTransferable()
                            .getTransferData(DataFlavor.javaFileListFlavor);
                    if (files != null && !files.isEmpty()) {
                        File first = files.get(0);
                        if (first.isFile()) {
                            loadSelectedFile(first.toPath());
                            return true;
                        }
                        showErrorDialog("Please drop a single regular file (not a folder).");
                    }
                } catch (Exception ex) {
                    showErrorDialog("Could not open dropped file: " + ex.getMessage());
                }
                return false;
            }
        };
        getRootPane().setTransferHandler(dropHandler);
        inputFileField.setTransferHandler(dropHandler);
    }

    private void bindEvents() {
        browseButton.addActionListener(e -> chooseInputFile());
        saveAsButton.addActionListener(e -> chooseOutputFile());
        showHideButton.addActionListener(e -> togglePasswordVisibility());
        encryptButton.addActionListener(e -> startOperation(true));
        decryptButton.addActionListener(e -> startOperation(false));
        cancelButton.addActionListener(e -> cancelActiveOperation());
        resetButton.addActionListener(e -> resetForm());
        openFolderButton.addActionListener(e -> openOutputFolder());

        DocumentListener strengthListener = new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                updatePasswordStrength();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                updatePasswordStrength();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                updatePasswordStrength();
            }
        };
        passwordField.getDocument().addDocumentListener(strengthListener);
    }

    private void chooseInputFile() {
        JFileChooser chooser = new JFileChooser(lastDirectory);
        chooser.setDialogTitle("Select File to Encrypt or Decrypt");
        chooser.setAcceptAllFileFilterUsed(true);
        chooser.addChoosableFileFilter(new FileNameExtensionFilter("Secure Java Files (*.sjf)", "sjf"));

        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            File selected = chooser.getSelectedFile();
            if (selected != null) {
                lastDirectory = selected.getParentFile();
                loadSelectedFile(selected.toPath());
            }
        }
    }

    private void loadSelectedFile(Path path) {
        try {
            FileManager.FileInfo info = FileManager.inspectFile(path);
            selectedFileInfo = info;
            customOutputChosen = false;

            inputFileField.setText(info.path().toString());
            inputFileField.setForeground(UIComponents.TEXT_WHITE);
            inputFileField.setCaretPosition(0);

            selectedNameValue.setText(truncateDisplay(info.fileName(), 24));
            selectedNameValue.setToolTipText(info.fileName());
            selectedSizeValue.setText(FileManager.formatFileSizeCompact(info.sizeBytes()));
            selectedSizeValue.setToolTipText(info.formattedSize());
            selectedTypeValue.setText(truncateDisplay(info.fileType(), 24));
            selectedTypeValue.setToolTipText(info.fileType());

            String magic = DecryptionService.peekFormat(info.path());
            boolean isSjf = info.isEncryptedExtension() || magic.equals("SJF2") || magic.equals("SJF1");

            if (isSjf) {
                Path suggested = FileManager.suggestDecryptOutput(info.path());
                setOutputPath(suggested);
                String badgeText = magic.equals("SJF1") ? "SJF1 ENCRYPTED" : "SJF ENCRYPTED";
                fileTypeBadge.update(badgeText, UIComponents.BLUE_BRIGHT, UIComponents.INFO_BG, UIComponents.INFO_BORDER);
                fileHintLabel.setText("Encrypted .sjf file detected \u2014 enter the original password and click Decrypt File.");
                fileHintLabel.setForeground(UIComponents.BLUE_BRIGHT);
                dashAlgorithm.setText(magic.equals("SJF1") ? "AES-256-GCM (SJF1 Legacy)" : "AES-256-GCM (SJF2)");
            } else {
                Path suggested = FileManager.suggestEncryptOutput(info.path());
                setOutputPath(suggested);
                fileTypeBadge.update("READY TO ENCRYPT", UIComponents.EMERALD_BRIGHT,
                        UIComponents.SUCCESS_BG, UIComponents.SUCCESS_BORDER);
                fileHintLabel.setText("Original file will NOT be modified. Encrypted copy will be saved as .sjf.");
                fileHintLabel.setForeground(UIComponents.TEXT_MUTED);
                dashAlgorithm.setText("AES-256-GCM / PBKDF2-SHA256");
            }

            setProgress(0, "File loaded: " + info.fileName(), UIComponents.EMERALD);
            updateDashboardReadyForFile(info, isSjf);
        } catch (Exception ex) {
            showErrorDialog("Could not read selected file:\n" + ex.getMessage());
        }
    }

    private void setOutputPath(Path path) {
        outputFileField.setText(path.toAbsolutePath().normalize().toString());
        outputFileField.setForeground(UIComponents.TEXT_WHITE);
        outputFileField.setCaretPosition(0);
    }

    private void chooseOutputFile() {
        JFileChooser chooser = new JFileChooser(lastDirectory);
        chooser.setDialogTitle("Choose Output File Location");
        String current = outputFileField.getText();
        if (selectedFileInfo != null && !current.isBlank() && !current.startsWith("Output path")) {
            chooser.setSelectedFile(new File(current));
        }
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            File target = chooser.getSelectedFile();
            if (target != null) {
                lastDirectory = target.getParentFile();
                customOutputChosen = true;
                setOutputPath(target.toPath());
            }
        }
    }

    private void togglePasswordVisibility() {
        passwordsVisible = !passwordsVisible;
        char echo = passwordsVisible ? (char) 0 : '\u2022';
        passwordField.setEchoChar(echo);
        confirmPasswordField.setEchoChar(echo);
        showHideButton.setText(passwordsVisible ? "Hide" : "Show");
        showHideButton.setIconKind(passwordsVisible ? UIComponents.IconKind.EYE_OFF : UIComponents.IconKind.EYE);
    }

    private void updatePasswordStrength() {
        char[] pw = passwordField.getPassword();
        try {
            PasswordValidator.Evaluation eval = PasswordValidator.evaluate(pw);
            strengthBar.setStrength(eval.strength());
            strengthLabel.setText(eval.label());
            Color labelColor = switch (eval.strength()) {
                case EMPTY -> UIComponents.TEXT_MUTED;
                case WEAK -> UIComponents.DANGER_BRIGHT;
                case FAIR -> UIComponents.WARNING;
                case GOOD -> UIComponents.BLUE_BRIGHT;
                case STRONG -> UIComponents.EMERALD_BRIGHT;
            };
            strengthLabel.setForeground(labelColor);
            strengthFeedbackLabel.setText(eval.feedback());
        } finally {
            PasswordValidator.clear(pw);
        }
    }

    private void startOperation(boolean encrypt) {
        if (operationRunning) {
            return;
        }
        if (selectedFileInfo == null) {
            showErrorDialog("Please select an input file first using the Browse button.");
            return;
        }
        String outputText = outputFileField.getText();
        if (outputText == null || outputText.isBlank() || outputText.startsWith("Output path")) {
            showErrorDialog("Please choose an output location using the Save As button.");
            return;
        }

        char[] password = passwordField.getPassword();
        char[] confirmation = encrypt ? confirmPasswordField.getPassword() : null;

        try {
            PasswordValidator.ValidationResult validation = encrypt
                    ? PasswordValidator.validateForEncryption(password, confirmation)
                    : PasswordValidator.validateForDecryption(password);

            if (!validation.valid()) {
                showErrorDialog(validation.message());
                return;
            }
            if (validation.warningOnly()) {
                int proceed = JOptionPane.showConfirmDialog(
                        this,
                        validation.message(),
                        "Weak Password Warning",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE
                );
                if (proceed != JOptionPane.YES_OPTION) {
                    return;
                }
            }
        } finally {
            PasswordValidator.clear(confirmation);
        }

        Path inputPath = selectedFileInfo.path();
        Path outputPath = Paths.get(outputText).toAbsolutePath().normalize();

        // Ensure .sjf extension when encrypting
        if (encrypt) {
            outputPath = FileManager.ensureSjfExtension(outputPath);
            setOutputPath(outputPath);
        } else if (!customOutputChosen && FileManager.sameFilePath(inputPath, outputPath)) {
            outputPath = FileManager.suggestDecryptOutput(inputPath);
            setOutputPath(outputPath);
        }

        if (!Files.isRegularFile(inputPath)) {
            PasswordValidator.clear(password);
            showErrorDialog("The selected input file no longer exists on disk.");
            return;
        }

        if (FileManager.sameFilePath(inputPath, outputPath)) {
            PasswordValidator.clear(password);
            showErrorDialog("The output file cannot be the same as the original input file.\n"
                    + "Please choose a different Save As location.");
            return;
        }

        // Confirm before replacing any existing output file
        if (Files.exists(outputPath)) {
            int choice = JOptionPane.showConfirmDialog(
                    this,
                    "The output file already exists:\n" + outputPath + "\n\nDo you want to replace it?",
                    "Confirm Overwrite",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.WARNING_MESSAGE
            );
            if (choice != JOptionPane.YES_OPTION) {
                PasswordValidator.clear(password);
                return;
            }
        }

        // Start background task
        cancelRequested.set(false);
        operationRunning = true;
        updateActionButtonsState();

        Color barColor = encrypt ? UIComponents.EMERALD : UIComponents.BLUE_BRIGHT;
        progressBar.setFillColor(barColor);
        progressBar.setIndeterminate(true);
        progressPercentLabel.setText("...");
        progressPercentLabel.setForeground(barColor);
        progressStageLabel.setText(encrypt ? "Starting encryption..." : "Starting decryption...");

        resultStatusBadge.update(
                encrypt ? "ENCRYPTING" : "DECRYPTING",
                encrypt ? UIComponents.EMERALD_BRIGHT : UIComponents.BLUE_BRIGHT,
                encrypt ? UIComponents.SUCCESS_BG : UIComponents.INFO_BG,
                encrypt ? UIComponents.SUCCESS_BORDER : UIComponents.INFO_BORDER
        );
        dashOperation.setText(encrypt ? "Encryption" : "Decryption");
        dashOriginalFile.setText(truncateDisplay(selectedFileInfo.fileName(), 28));
        dashOriginalFile.setToolTipText(inputPath.toString());
        dashOutputFile.setText(truncateDisplay(outputPath.getFileName().toString(), 28));
        dashOutputFile.setToolTipText(outputPath.toString());
        dashSizeChange.setText(FileManager.formatFileSizeCompact(selectedFileInfo.sizeBytes()) + " \u2192 ...");
        dashDuration.setText("Working...");
        dashIntegrity.setText("Verifying...");
        setMessageBox(
                UIComponents.INFO_BG,
                UIComponents.INFO_BORDER,
                UIComponents.TEXT_SECONDARY,
                (encrypt ? "Encrypting" : "Decrypting")
                        + " \"" + selectedFileInfo.fileName() + "\" securely in the background. "
                        + "Please wait or click Cancel to abort safely."
        );

        activeWorker = new CryptoWorker(encrypt, inputPath, outputPath, password);
        activeWorker.execute();
    }

    private void cancelActiveOperation() {
        if (operationRunning && activeWorker != null) {
            cancelRequested.set(true);
            activeWorker.cancel(true);
            cancelButton.setEnabled(false);
            progressStageLabel.setText("Cancelling and cleaning up temporary files...");
        }
    }

    private void resetForm() {
        if (operationRunning) {
            return;
        }
        selectedFileInfo = null;
        customOutputChosen = false;
        lastOutputFile = null;

        inputFileField.setText("No file selected yet...");
        inputFileField.setForeground(UIComponents.TEXT_MUTED);
        outputFileField.setText("Output path is suggested automatically...");
        outputFileField.setForeground(UIComponents.TEXT_MUTED);
        selectedNameValue.setText("No file selected");
        selectedNameValue.setToolTipText(null);
        selectedSizeValue.setText("\u2014");
        selectedSizeValue.setToolTipText(null);
        selectedTypeValue.setText("\u2014");
        selectedTypeValue.setToolTipText(null);
        fileTypeBadge.update("NO FILE", UIComponents.TEXT_MUTED, UIComponents.INPUT_BG, UIComponents.CARD_BORDER);
        fileHintLabel.setText("Tip: Browse or drag & drop any file here to encrypt or decrypt it.");
        fileHintLabel.setForeground(UIComponents.TEXT_MUTED);

        clearPasswordFields();
        updatePasswordStrength();

        setProgress(0, "Ready to protect your files.", UIComponents.EMERALD);
        resultStatusBadge.update("READY", UIComponents.EMERALD_BRIGHT,
                UIComponents.SUCCESS_BG, UIComponents.SUCCESS_BORDER);
        dashOperation.setText("\u2014");
        dashOriginalFile.setText("\u2014");
        dashOriginalFile.setToolTipText(null);
        dashOutputFile.setText("\u2014");
        dashOutputFile.setToolTipText(null);
        dashSizeChange.setText("\u2014");
        dashAlgorithm.setText("AES-256-GCM / PBKDF2-SHA256");
        dashDuration.setText("\u2014");
        dashIntegrity.setText("Awaiting operation");
        setMessageBox(
                UIComponents.INFO_BG,
                UIComponents.INFO_BORDER,
                UIComponents.TEXT_SECONDARY,
                "Select a file, enter your password, and choose Encrypt File or Decrypt File. "
                        + "Detailed results and safety checks will appear here."
        );
        openFolderButton.setEnabled(false);
    }

    private void openOutputFolder() {
        try {
            FileManager.openContainingFolder(lastOutputFile);
        } catch (Exception ex) {
            showErrorDialog("Could not open folder:\n" + ex.getMessage());
        }
    }

    private void updateDashboardReadyForFile(FileManager.FileInfo info, boolean isSjf) {
        resultStatusBadge.update("READY",
                isSjf ? UIComponents.BLUE_BRIGHT : UIComponents.EMERALD_BRIGHT,
                isSjf ? UIComponents.INFO_BG : UIComponents.SUCCESS_BG,
                isSjf ? UIComponents.INFO_BORDER : UIComponents.SUCCESS_BORDER);
        dashOperation.setText(isSjf ? "Ready to Decrypt" : "Ready to Encrypt");
        dashOriginalFile.setText(truncateDisplay(info.fileName(), 28));
        dashOriginalFile.setToolTipText(info.path().toString());
        dashOutputFile.setText(truncateDisplay(Paths.get(outputFileField.getText()).getFileName().toString(), 28));
        dashOutputFile.setToolTipText(outputFileField.getText());
        dashSizeChange.setText(FileManager.formatFileSizeCompact(info.sizeBytes()));
        dashDuration.setText("\u2014");
        dashIntegrity.setText(isSjf ? "Will verify on decrypt" : "Will embed GCM tag");
        setMessageBox(
                isSjf ? UIComponents.INFO_BG : UIComponents.SUCCESS_BG,
                isSjf ? UIComponents.INFO_BORDER : UIComponents.SUCCESS_BORDER,
                UIComponents.TEXT_SECONDARY,
                isSjf
                        ? "Encrypted file loaded. Enter the original password (confirmation is not needed) and click Decrypt File."
                        : "File loaded and ready. Enter a strong password, confirm it, and click Encrypt File to create a .sjf file."
        );
    }

    private void handleSuccess(boolean encrypt, EncryptionService.OperationResult result) {
        operationRunning = false;
        activeWorker = null;
        lastOutputFile = result.outputFile();
        updateActionButtonsState();

        String verb = encrypt ? "encrypted" : "decrypted";
        setProgress(100, "Success! File " + verb + " safely.",
                encrypt ? UIComponents.EMERALD : UIComponents.BLUE_BRIGHT);

        resultStatusBadge.update(
                "SUCCESS",
                UIComponents.EMERALD_BRIGHT,
                UIComponents.SUCCESS_BG,
                UIComponents.SUCCESS_BORDER
        );
        dashOperation.setText(encrypt ? "Encryption Complete" : "Decryption Complete");
        dashOriginalFile.setText(truncateDisplay(result.originalFileName(), 28));
        dashOriginalFile.setToolTipText(result.inputFile().toString());
        dashOutputFile.setText(truncateDisplay(result.outputFile().getFileName().toString(), 28));
        dashOutputFile.setToolTipText(result.outputFile().toString());
        dashSizeChange.setText(FileManager.formatFileSizeCompact(result.inputBytes())
                + " \u2192 " + FileManager.formatFileSizeCompact(result.outputBytes()));
        dashAlgorithm.setText(result.algorithm() + " [" + result.formatVersion() + "]");
        dashDuration.setText(formatDuration(result.durationMs()));
        dashIntegrity.setText(encrypt ? "Authenticated Tag Created" : "Verified \u2713 Authentic");
        openFolderButton.setEnabled(Files.exists(result.outputFile()));

        String extraNameNote = "";
        if (!encrypt && !result.originalFileName().equals(result.outputFile().getFileName().toString())) {
            extraNameNote = "\nOriginal filename inside archive: " + result.originalFileName();
        }
        setMessageBox(
                UIComponents.SUCCESS_BG,
                UIComponents.SUCCESS_BORDER,
                UIComponents.TEXT_WHITE,
                "SUCCESS: Your file was " + verb + " successfully!\n"
                        + result.details() + "\n"
                        + "Saved to: " + result.outputFile()
                        + extraNameNote
        );

        clearPasswordFields();
        updatePasswordStrength();

        JOptionPane.showMessageDialog(
                this,
                "Your file has been " + verb + " successfully!\n\n"
                        + "Original File: " + result.originalFileName() + "\n"
                        + "Output File: " + result.outputFile() + "\n"
                        + "Time Taken: " + formatDuration(result.durationMs()),
                encrypt ? "Encryption Complete" : "Decryption Complete",
                JOptionPane.INFORMATION_MESSAGE
        );
    }

    private void handleCancellation(boolean encrypt) {
        operationRunning = false;
        activeWorker = null;
        updateActionButtonsState();

        setProgress(0, "Operation cancelled. No output file was written.", UIComponents.WARNING);
        resultStatusBadge.update(
                "CANCELLED",
                UIComponents.WARNING,
                UIComponents.WARNING_BG,
                UIComponents.WARNING_BORDER
        );
        dashOperation.setText((encrypt ? "Encryption" : "Decryption") + " Cancelled");
        dashDuration.setText("\u2014");
        dashIntegrity.setText("Aborted safely");
        setMessageBox(
                UIComponents.WARNING_BG,
                UIComponents.WARNING_BORDER,
                UIComponents.WARNING,
                "The operation was cancelled by the user. All temporary files were removed and your original file is untouched."
        );
    }

    private void handleFailure(boolean encrypt, Throwable error) {
        operationRunning = false;
        activeWorker = null;
        updateActionButtonsState();

        String friendlyMessage = error != null && error.getMessage() != null && !error.getMessage().isBlank()
                ? error.getMessage()
                : "An unexpected error occurred during the operation.";

        setProgress(0, "Operation failed.", UIComponents.DANGER);
        resultStatusBadge.update(
                "FAILED",
                UIComponents.DANGER_BRIGHT,
                UIComponents.DANGER_BG,
                UIComponents.DANGER_BORDER
        );
        dashOperation.setText((encrypt ? "Encryption" : "Decryption") + " Failed");
        dashDuration.setText("\u2014");
        dashIntegrity.setText(error instanceof DecryptionService.DecryptionAuthException
                ? "Authentication Failed \u2717"
                : "Not Completed");
        setMessageBox(
                UIComponents.DANGER_BG,
                UIComponents.DANGER_BORDER,
                UIComponents.DANGER_BRIGHT,
                "ERROR: " + friendlyMessage + "\nNo unverified or corrupted output file was written."
        );
        showErrorDialog(friendlyMessage);
    }

    private void setProgress(int percent, String stage, Color color) {
        progressBar.setIndeterminate(false);
        progressBar.setFillColor(color);
        progressBar.setValue(percent);
        progressPercentLabel.setText(percent + "%");
        progressPercentLabel.setForeground(color);
        progressStageLabel.setText(stage);
    }

    private void setMessageBox(Color bg, Color border, Color fg, String text) {
        messageBox.setCardColors(bg, border);
        messageText.setForeground(fg);
        messageText.setText(text);
        messageText.setCaretPosition(0);
    }

    private void updateActionButtonsState() {
        browseButton.setEnabled(!operationRunning);
        saveAsButton.setEnabled(!operationRunning);
        passwordField.setEnabled(!operationRunning);
        confirmPasswordField.setEnabled(!operationRunning);
        showHideButton.setEnabled(!operationRunning);
        encryptButton.setEnabled(!operationRunning);
        decryptButton.setEnabled(!operationRunning);
        resetButton.setEnabled(!operationRunning);
        cancelButton.setEnabled(operationRunning);
    }

    private void clearPasswordFields() {
        passwordField.setText("");
        confirmPasswordField.setText("");
    }

    private void showErrorDialog(String message) {
        JOptionPane.showMessageDialog(this, message, "Secure Java File \u2014 Error", JOptionPane.ERROR_MESSAGE);
    }

    private void showHelpDialog() {
        JDialog dialog = new JDialog(this, "Secure Java File \u2014 User Guide", true);
        dialog.setSize(560, 460);
        dialog.setLocationRelativeTo(this);

        UIComponents.GradientPanel content = new UIComponents.GradientPanel();
        content.setLayout(new BorderLayout(0, 12));
        content.setBorder(new EmptyBorder(18, 20, 16, 20));

        JLabel title = UIComponents.label("How to Use Secure Java File", Font.BOLD, 18f, UIComponents.TEXT_WHITE);
        content.add(title, BorderLayout.NORTH);

        JTextArea guide = new JTextArea(
                "ENCRYPTING A FILE\n"
                        + "1. Click 'Browse...' (or drag and drop a file onto the window).\n"
                        + "2. Optionally click 'Save As...' to pick a custom location.\n"
                        + "3. Enter a strong password (at least 8 characters) and confirm it.\n"
                        + "4. Click 'Encrypt File' to create a protected .sjf copy.\n"
                        + "   Your original file is NEVER modified or deleted.\n\n"
                        + "DECRYPTING A FILE\n"
                        + "1. Select your encrypted .sjf file.\n"
                        + "2. Enter the exact original password (confirmation is not needed).\n"
                        + "3. Click 'Decrypt File' to verify and restore the file.\n\n"
                        + "SECURITY DETAILS\n"
                        + "\u2022 Cipher: AES-256-GCM (authenticated encryption with 128-bit tag)\n"
                        + "\u2022 Key Derivation: PBKDF2WithHmacSHA256 (210,000 iterations)\n"
                        + "\u2022 Randomness: Unique SecureRandom 16-byte salt & 12-byte base nonce\n"
                        + "\u2022 Tamper Protection: Any altered byte, chunk reorder, or truncation is detected\n"
                        + "\u2022 Memory Safety: Streams files in 64 KiB chunks & clears password buffers\n"
                        + "\u2022 Privacy: 100% offline. Passwords are NEVER saved in plain text.\n\n"
                        + "IMPORTANT REMINDER\n"
                        + "Because no backdoor or saved password exists, losing your password means "
                        + "the encrypted file cannot be recovered."
        );
        guide.setEditable(false);
        guide.setLineWrap(true);
        guide.setWrapStyleWord(true);
        guide.setBackground(UIComponents.CARD_BG);
        guide.setForeground(UIComponents.TEXT_SECONDARY);
        guide.setFont(UIComponents.font(Font.PLAIN, 12.5f));
        guide.setBorder(new EmptyBorder(12, 14, 12, 14));

        JScrollPane sp = new JScrollPane(guide);
        sp.setBorder(BorderFactory.createLineBorder(UIComponents.CARD_BORDER));
        content.add(sp, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        bottom.setOpaque(false);
        UIComponents.StyledButton closeBtn = new UIComponents.StyledButton(
                "Got It", UIComponents.EMERALD, UIComponents.EMERALD_HOVER, UIComponents.EMERALD_PRESSED,
                UIComponents.IconKind.NONE
        );
        closeBtn.setMargin(new Insets(8, 20, 8, 20));
        closeBtn.addActionListener(e -> dialog.dispose());
        bottom.add(closeBtn);
        content.add(bottom, BorderLayout.SOUTH);

        dialog.setContentPane(content);
        dialog.setVisible(true);
    }

    private static String truncateDisplay(String text, int maxChars) {
        if (text == null || text.length() <= maxChars) {
            return text == null ? "" : text;
        }
        return text.substring(0, maxChars - 3) + "...";
    }

    private static String formatDuration(long ms) {
        if (ms < 1000) {
            return ms + " ms";
        }
        return String.format(Locale.ROOT, "%.2f s", ms / 1000.0);
    }

    private record ProgressUpdate(String stage, long processed, long total) {
    }

    private final class CryptoWorker extends javax.swing.SwingWorker<EncryptionService.OperationResult, ProgressUpdate> {
        private final boolean encrypt;
        private final Path inputPath;
        private final Path outputPath;
        private final char[] password;

        private CryptoWorker(boolean encrypt, Path inputPath, Path outputPath, char[] password) {
            this.encrypt = encrypt;
            this.inputPath = inputPath;
            this.outputPath = outputPath;
            this.password = password;
        }

        @Override
        protected EncryptionService.OperationResult doInBackground() throws Exception {
            EncryptionService.ProgressListener listener = new EncryptionService.ProgressListener() {
                @Override
                public void onProgress(String stage, long bytesProcessed, long totalBytes) {
                    publish(new ProgressUpdate(stage, bytesProcessed, totalBytes));
                }

                @Override
                public boolean isCancelled() {
                    return cancelRequested.get() || CryptoWorker.this.isCancelled();
                }
            };
            try {
                if (encrypt) {
                    return EncryptionService.encryptFile(inputPath, outputPath, password, listener);
                }
                return DecryptionService.decryptFile(inputPath, outputPath, password, listener);
            } finally {
                PasswordValidator.clear(password);
            }
        }

        @Override
        protected void process(List<ProgressUpdate> chunks) {
            if (chunks.isEmpty() || cancelRequested.get()) {
                return;
            }
            ProgressUpdate latest = chunks.get(chunks.size() - 1);
            progressStageLabel.setText(latest.stage());
            if (latest.total() > 0 && latest.processed() > 0) {
                int pct = (int) Math.min(100L, (latest.processed() * 100L) / latest.total());
                progressBar.setIndeterminate(false);
                progressBar.setValue(pct);
                progressPercentLabel.setText(pct + "%");
            } else if (latest.stage().contains("Deriving") || latest.stage().contains("Generating")) {
                progressBar.setIndeterminate(true);
                progressPercentLabel.setText("...");
            }
        }

        @Override
        protected void done() {
            PasswordValidator.clear(password);
            if (isCancelled() || cancelRequested.get()) {
                handleCancellation(encrypt);
                return;
            }
            try {
                EncryptionService.OperationResult result = get();
                handleSuccess(encrypt, result);
            } catch (CancellationException cex) {
                handleCancellation(encrypt);
            } catch (ExecutionException eex) {
                Throwable cause = eex.getCause() != null ? eex.getCause() : eex;
                if (cause instanceof CancellationException) {
                    handleCancellation(encrypt);
                } else {
                    handleFailure(encrypt, cause);
                }
            } catch (Exception ex) {
                handleFailure(encrypt, ex);
            }
        }
    }

    public static void main(String[] args) {
        System.setProperty("awt.useSystemAAFontSettings", "on");
        System.setProperty("swing.aatext", "true");
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
                // Fall back to default Swing L&F.
            }
            new SecureJavaFile().setVisible(true);
        });
    }
}
