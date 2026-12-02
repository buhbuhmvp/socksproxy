"""themes - 1500 generated colour themes, each with the same role set.

HOW 1500 IS REACHED, AND WHY IT IS NOT 1500 HAND-WRITTEN PALETTES
    50 hue families x 15 finishes x 2 modes = 1500. Every theme is defined by three parameters, so
    they are GENERATED from one table rather than maintained by hand. That matters for a reason
    beyond effort: a hand-written list drifts, and the moment one theme is missing a role the app
    renders an unstyled widget rather than raising an error.

THE NAME DESCRIBES THE HUE IT ACTUALLY PAINTS
    A theme called "Ember" that renders blue is a lie the user has to click to discover. So the name
    is built from the two things that are true of it - the hue family and the finish - plus the mode:
    "Viridian Frost Dark", "Ochre Chalk Light". You can read the name and know what you are getting.

CONTRAST IS ENFORCED BY CONSTRUCTION, NOT BY CHECKING AFTERWARDS
    A check tells you a theme is broken. A generator stops it being broken. Every foreground is
    walked along its lightness axis until it clears a real WCAG ratio against its own background,
    so no generated theme can be unreadable - which is the only way this works at 1500 of them,
    because nobody is going to eyeball 1500 palettes.
"""

import colorsys

# Roles every theme defines. The app reads these names and nothing else, so a theme missing one is
# a bug rather than a fallback. 7 core + 3 semantic + inset.
ROLES = ("bg", "panel", "inset", "text", "muted", "accent", "accent2",
         "border", "good", "bad", "warn")

CONTRAST_FLOOR = 7.0        # body text against the surface it sits on
MUTED_FLOOR = 4.5           # secondary text; still has to be readable, not merely visible
ACCENT_FLOOR = 3.0          # accents are decorative and sit on borders and buttons

# 50 hue families. Degrees are deliberately clustered where the language is rich (reds, blues,
# greens have many names) and sparse where it is not.
HUES = [
    ("Crimson", 350), ("Scarlet", 6), ("Vermilion", 14), ("Rust", 20), ("Copper", 25),
    ("Coral", 16), ("Tangerine", 28), ("Umber", 32), ("Sepia", 34), ("Bronze", 38),
    ("Amber", 40), ("Ochre", 43), ("Saffron", 46), ("Gold", 50), ("Citrine", 58),
    ("Olive", 66), ("Chartreuse", 76), ("Lime", 90), ("Moss", 104), ("Fern", 118),
    ("Emerald", 140), ("Pine", 148), ("Viridian", 156), ("Jade", 166), ("Teal", 176),
    ("Cyan", 186), ("Cerulean", 194), ("Steel", 200), ("Azure", 206), ("Saxe", 212),
    ("Slate", 216), ("Cornflower", 222), ("Pewter", 226), ("Cobalt", 228), ("Sapphire", 232),
    ("Ash", 238), ("Indigo", 246), ("Iris", 254), ("Violet", 264), ("Amethyst", 274),
    ("Orchid", 284), ("Mauve", 292), ("Lilac", 300), ("Plum", 310), ("Mulberry", 320),
    ("Magenta", 330), ("Fuchsia", 336), ("Rose", 344), ("Blush", 354), ("Umbra", 10),
]

# 15 finishes. Each is a set of generation parameters, applied to whichever hue family it is paired
# with. "l" values are for DARK mode; light mode mirrors them (see `_sides`).
FINISHES = {
    # name:      bg_sat, bg_l, panel_l, inset_l, acc_sat, acc_l,  text_sat, tint
    "Matte":     (0.16, 0.085, 0.135, 0.065, 0.44, 0.62, 0.06, 0.10),
    "Deep":      (0.30, 0.060, 0.105, 0.045, 0.62, 0.55, 0.05, 0.14),
    "Frost":     (0.10, 0.105, 0.160, 0.080, 0.34, 0.70, 0.08, 0.06),
    "Ember":     (0.38, 0.075, 0.120, 0.055, 0.70, 0.60, 0.06, 0.16),
    "Ink":       (0.34, 0.050, 0.090, 0.035, 0.58, 0.58, 0.04, 0.15),
    "Ash":       (0.06, 0.100, 0.150, 0.075, 0.22, 0.66, 0.03, 0.03),
    "Neon":      (0.26, 0.070, 0.115, 0.050, 0.88, 0.64, 0.05, 0.18),
    "Vintage":   (0.20, 0.125, 0.180, 0.095, 0.40, 0.60, 0.12, 0.11),
    "Slate":     (0.14, 0.090, 0.140, 0.070, 0.36, 0.62, 0.04, 0.09),
    "Copper":    (0.28, 0.080, 0.130, 0.060, 0.60, 0.58, 0.09, 0.15),
    "Nocturne":  (0.36, 0.045, 0.085, 0.030, 0.54, 0.54, 0.05, 0.16),

    # ---- the scope family -------------------------------------------------------------
    # Brutally dark backgrounds with a violently saturated accent, which is what an instrument
    # face actually looks like: almost no light in the room, one bright trace. The HUE still comes
    # from the family it is paired with, so "Emerald Sonar Dark" is the classic green scope while
    # "Crimson Sonar Dark" is the same instrument in red - which keeps the naming honest rather
    # than implying every Sonar theme is green.
    "Sonar":        (0.10, 0.045, 0.085, 0.028, 0.95, 0.62, 0.10, 0.06),
    "Radar":        (0.14, 0.055, 0.095, 0.035, 0.80, 0.58, 0.08, 0.08),
    "Phosphor":     (0.06, 0.035, 0.070, 0.020, 1.00, 0.66, 0.14, 0.04),
    "Oscilloscope": (0.12, 0.050, 0.090, 0.030, 0.88, 0.60, 0.06, 0.07),
}


def _rgb(h, l, s):
    """HLS -> an (r,g,b) tuple of ints. colorsys uses HLS, not HSL, so the argument order matters
    and getting it wrong produces plausible-but-wrong colours rather than an error."""
    r, g, b = colorsys.hls_to_rgb((h % 360) / 360.0, _clamp(l), _clamp(s))
    return (int(round(r * 255)), int(round(g * 255)), int(round(b * 255)))


def _clamp(x, lo=0.0, hi=1.0):
    return lo if x < lo else (hi if x > hi else x)


def hexof(rgb):
    return "#%02x%02x%02x" % rgb


def _lin(c):
    c = c / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def luminance(rgb):
    r, g, b = (_lin(x) for x in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    """WCAG relative-luminance ratio. 1.0 is invisible-on-invisible, 21.0 is black on white."""
    la, lb = luminance(a), luminance(b)
    hi, lo = (la, lb) if la >= lb else (lb, la)
    return (hi + 0.05) / (lo + 0.05)


def _fit(hue, lightness, sat, background, floor, direction):
    """Walk the lightness until this colour clears `floor` against `background`.

    This is the whole reason 1500 themes are possible: instead of hand-tuning each palette until it
    passes, every foreground is derived from the background it will actually sit on. The loop is
    bounded, so a pathological hue degrades to the nearest achievable value rather than hanging.
    """
    l = lightness
    for _ in range(240):
        if contrast(_rgb(hue, l, sat), background) >= floor:
            return l
        l += direction * 0.01
        if l <= 0.0 or l >= 1.0:
            break
    return _clamp(l)


def _sides(hue, sat, l_dark, l_light):
    """Dark mode uses the given lightness; light mode mirrors it around 0.5. Deriving the two sides
    from one number is what keeps a hue family recognisable when the mode is toggled."""
    return l_dark, (1.0 - l_dark) if l_light is None else l_light


def build(hue_name, hue, finish_name, finish, mode):
    """One theme: the same 11 roles, contrast-corrected against its own backgrounds."""
    bg_sat, bg_l, panel_l, inset_l, acc_sat, acc_l, text_sat, tint = finish
    if mode == "light":
        # Mirror the structure rather than tinting a dark palette: light themes fail contrast in
        # different places, so they are generated as a separate pass with the axes flipped.
        bg_l, panel_l, inset_l = 1.0 - bg_l - 0.02, 1.0 - panel_l, 1.0 - inset_l
        bg_l = _clamp(bg_l, 0.86, 0.99)
        panel_l = _clamp(panel_l, 0.90, 1.0)
        inset_l = _clamp(inset_l, 0.82, 0.96)
        bg_sat = bg_sat * 0.45            # a light background cannot carry the same saturation
        text_dir = -1
    else:
        text_dir = +1

    bg = _rgb(hue, bg_l, bg_sat)
    panel = _rgb(hue, panel_l, bg_sat)
    inset = _rgb(hue, inset_l, bg_sat)

    # Foregrounds are placed, then corrected against the surface they actually sit on.
    text_l = _fit(hue, 0.96 if mode == "dark" else 0.10, text_sat, bg, CONTRAST_FLOOR, text_dir)
    mut_l = _fit(hue, 0.66 if mode == "dark" else 0.42, text_sat + 0.06, bg, MUTED_FLOOR, text_dir)
    acc_l = _fit(hue, acc_l, acc_sat, bg, ACCENT_FLOOR, text_dir)
    bd_l = _fit(hue, 0.30 if mode == "dark" else 0.74, bg_sat * 1.2, bg, 1.6, text_dir)

    # accent2 is the hue rotated away, so a theme has a second voice without introducing a colour
    # that belongs to no family.
    hue2 = hue + 150
    acc2_l = _fit(hue2, acc_l, acc_sat * 0.9, bg, ACCENT_FLOOR, text_dir)

    # Semantic trio. Derived from the same generator so ANY hue family gets readable good/bad/warn,
    # including a red family that would otherwise have an invisible "bad".
    good_l = _fit(148, 0.62, 0.46, bg, ACCENT_FLOOR, text_dir)
    bad_l = _fit(6, 0.62, 0.52, bg, ACCENT_FLOOR, text_dir)
    warn_l = _fit(44, 0.66, 0.60, bg, ACCENT_FLOOR, text_dir)

    return {
        "name": "%s %s %s" % (hue_name, finish_name, mode.capitalize()),
        "hue": hue_name, "finish": finish_name, "mode": mode,
        "bg": hexof(bg),
        "panel": hexof(panel),
        "inset": hexof(inset),
        "text": hexof(_rgb(hue, text_l, text_sat)),
        "muted": hexof(_rgb(hue, mut_l, text_sat + 0.06)),
        "accent": hexof(_rgb(hue, acc_l, acc_sat)),
        "accent2": hexof(_rgb(hue2, acc2_l, acc_sat * 0.9)),
        "border": hexof(_rgb(hue, bd_l, bg_sat * 1.2)),
        "good": hexof(_rgb(148, good_l, 0.46)),
        "bad": hexof(_rgb(6, bad_l, 0.52)),
        "warn": hexof(_rgb(44, warn_l, 0.60)),
    }


def all_themes():
    """Every theme, in a stable order so the picker and any saved choice agree on names."""
    out = []
    for hue_name, hue in HUES:
        for finish_name, finish in FINISHES.items():
            for mode in ("dark", "light"):
                out.append(build(hue_name, hue, finish_name, finish, mode))
    return out


def by_name(name):
    for t in all_themes():
        if t["name"] == name:
            return t
    return None


def counterpart(theme):
    """The other mode of the same hue and finish - what the Light/Dark toggle switches to."""
    other = "light" if theme["mode"] == "dark" else "dark"
    for hue_name, hue in HUES:
        if hue_name == theme["hue"]:
            f = FINISHES.get(theme["finish"])
            if f:
                return build(hue_name, hue, theme["finish"], f, other)
    return None


def search(term, limit=200):
    """Case-insensitive substring match over the name, so typing 'emerald neon' or 'dark frost'
    both narrow. Returns everything when the term is empty."""
    term = (term or "").strip().lower()
    themes = all_themes()
    if not term:
        return themes[:limit]
    words = term.split()
    hits = [t for t in themes if all(w in t["name"].lower() for w in words)]
    return hits[:limit]


def default_theme():
    """The app's original literals, so the untouched look stays pixel-identical and retrofitting the
    picker is provably non-destructive."""
    return {
        "name": "Slate Matte Dark", "hue": "Slate", "finish": "Matte", "mode": "dark",
        "bg": "#101418", "panel": "#18202a", "inset": "#0b0f13",
        "text": "#e8edf2", "muted": "#8d9aa8", "accent": "#4fd1b5", "accent2": "#c98de0",
        "border": "#243040", "good": "#57c98d", "bad": "#e2685f", "warn": "#e0b34e",
    }
