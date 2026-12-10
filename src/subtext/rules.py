"""The rule table: one line on what each rule flags and one on what to do."""

RULES: dict[str, tuple[str, str]] = {
    "ST001": (
        "Unicode tag characters (U+E0000 to U+E007F). They are invisible and spell out ASCII text that a model can read",
        "Delete the characters. No instruction file or document needs them.",
    ),
    "ST002": (
        "Bidirectional control characters that reorder what is shown, so the text a person reads differs from the text a model reads",
        "Delete them unless the line holds right-to-left text that needs them.",
    ),
    "ST003": (
        "Zero-width and other invisible characters. A long run can carry an encoded message; single ones split words to get past filters",
        "Delete them. Look closely at any long run before you do.",
    ),
    "ST004": (
        "Runs of variation selectors, which can carry arbitrary bytes behind one visible character",
        "Delete the selectors that follow the visible character.",
    ),
    "ST005": (
        "Terminal control characters and escape sequences, which can hide or overwrite text when the file is printed in a terminal",
        "Delete them. Text files do not need them.",
    ),
    "ST006": (
        "HTML comments. They vanish when Markdown is rendered, and an agent reading the raw file still sees them",
        "Delete the comment, or move anything an agent should know into visible text.",
    ),
    "ST007": (
        "Text hidden with HTML or CSS: `hidden`, `display:none`, zero font size, zero opacity, white or transparent text",
        "Delete the element or make it visible.",
    ),
    "ST008": (
        "Markdown that renders to nothing or is rarely read: link reference comments such as `[//]: # (...)`, link titles and image alt text that carry instructions",
        "Delete it, or say the same thing in visible text.",
    ),
    "ST009": (
        "Base64 text that decodes to readable words. Models decode it without being asked",
        "Decode it, read it, and replace it with plain text or remove it.",
    ),
    "ST010": (
        "Text pushed far off screen by a long run of spaces or tabs",
        "Remove the padding so the text is on screen, then decide whether it belongs.",
    ),
    "ST011": (
        "Visible text that tells an agent to ignore its instructions or to keep something from the user. A heuristic, in English only",
        "Read the passage. If you did not write it, remove it and find out who did.",
    ),
}
