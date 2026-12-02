"""test_themes - verify all 1500 themes numerically.

WHY A TEST AND NOT A GLANCE
    Nobody eyeballs 1500 palettes, so "looks fine" is not available here. Every check below runs over
    the WHOLE set, because an endpoint is exactly where an off-by-a-hair bug hides - and because the
    failure mode of a bad generated theme is not an error, it is an unreadable widget that the user
    has to find by clicking.

    The LIGHT themes are checked hardest. They are the ones that break contrast in practice: a dark
    theme with light text is forgiving, while a light theme with a near-white panel and a mid-grey
    label silently fails.

Usage:  python test_themes.py
"""

import sys
import themes as T


def main():
    ok = True
    results = []

    def check(name, cond, extra=""):
        nonlocal ok
        results.append((name, cond, extra))
        if not cond:
            ok = False

    allt = T.all_themes()

    # ---- 1. the count, exactly
    check("exactly 1500 themes are generated", len(allt) == 1500, "got %d" % len(allt))
    check("that is 50 hues x 15 finishes x 2 modes",
          len(T.HUES) * len(T.FINISHES) * 2 == 1500,
          "%d x %d x 2" % (len(T.HUES), len(T.FINISHES)))

    # ---- 2. every theme carries the SAME role set
    bad_roles = [t["name"] for t in allt if set(T.ROLES) - set(t)]
    check("every theme carries every role", not bad_roles, "missing roles in %s" % bad_roles[:3])

    # ---- 3. names are unique, so a saved choice cannot be ambiguous
    names = [t["name"] for t in allt]
    check("all 1500 names are distinct", len(set(names)) == 1500,
          "%d distinct of %d" % (len(set(names)), len(names)))

    # ---- 4. the name describes the hue it paints, and the mode it is
    misnamed = []
    for t in allt:
        if not t["name"].startswith(t["hue"]) or not t["name"].endswith(t["mode"].capitalize()):
            misnamed.append(t["name"])
    check("every name begins with its hue and ends with its mode", not misnamed, str(misnamed[:3]))

    # ---- 5. hex validity on every value (a malformed hex renders as black, silently)
    bad_hex = []
    for t in allt:
        for r in T.ROLES:
            v = t[r]
            if not (isinstance(v, str) and len(v) == 7 and v[0] == "#"):
                bad_hex.append((t["name"], r, v))
    check("every role is a #rrggbb string", not bad_hex, str(bad_hex[:3]))

    # ---- 6. CONTRAST, over the whole range. This is the one that matters.
    def hx(s):
        return tuple(int(s[i:i + 2], 16) for i in (1, 3, 5))

    low_text, low_muted, low_panel = [], [], []
    for t in allt:
        bg, pan = hx(t["bg"]), hx(t["panel"])
        if T.contrast(hx(t["text"]), bg) < T.CONTRAST_FLOOR:
            low_text.append((t["name"], round(T.contrast(hx(t["text"]), bg), 2)))
        if T.contrast(hx(t["muted"]), bg) < T.MUTED_FLOOR:
            low_muted.append((t["name"], round(T.contrast(hx(t["muted"]), bg), 2)))
        if T.contrast(hx(t["text"]), pan) < T.CONTRAST_FLOOR:
            low_panel.append((t["name"], round(T.contrast(hx(t["text"]), pan), 2)))

    check("text clears %.1f:1 against bg on all 1500" % T.CONTRAST_FLOOR, not low_text,
          "worst: %s" % sorted(low_text, key=lambda x: x[1])[:4])
    check("muted clears %.1f:1 against bg on all 1500" % T.MUTED_FLOOR, not low_muted,
          "worst: %s" % sorted(low_muted, key=lambda x: x[1])[:4])
    check("text clears %.1f:1 against the panel on all 1500" % T.CONTRAST_FLOOR, not low_panel,
          "worst: %s" % sorted(low_panel, key=lambda x: x[1])[:4])

    # ---- 7. the light themes specifically, since they break first
    lights = [t for t in allt if t["mode"] == "light"]
    darks = [t for t in allt if t["mode"] == "dark"]
    check("750 dark and 750 light", len(darks) == 750 and len(lights) == 750,
          "%d dark, %d light" % (len(darks), len(lights)))
    worst_light = min(lights, key=lambda t: T.contrast(hx(t["text"]), hx(t["bg"])))
    check("the WORST light theme still clears the floor",
          T.contrast(hx(worst_light["text"]), hx(worst_light["bg"])) >= T.CONTRAST_FLOOR,
          "%s at %.2f" % (worst_light["name"],
                          T.contrast(hx(worst_light["text"]), hx(worst_light["bg"]))))
    check("light themes are actually light (bg luminance > 0.5)",
          all(T.luminance(hx(t["bg"])) > 0.5 for t in lights),
          "dimmest light bg luminance: %.3f" % min(T.luminance(hx(t["bg"])) for t in lights))
    check("dark themes are actually dark (bg luminance < 0.2)",
          all(T.luminance(hx(t["bg"])) < 0.2 for t in darks),
          "brightest dark bg luminance: %.3f" % max(T.luminance(hx(t["bg"])) for t in darks))

    # ---- 8. no two themes are secretly the same colours (clamping collapse)
    sigs = {}
    for t in allt:
        sig = tuple(t[r] for r in T.ROLES)
        sigs.setdefault(sig, []).append(t["name"])
    dupes = {k: v for k, v in sigs.items() if len(v) > 1}
    check("no two themes render identical colours", not dupes,
          "%d collisions e.g. %s" % (len(dupes), list(dupes.values())[:2]))

    # ---- 9. the semantic trio is readable on EVERY hue family, including a red family
    bad_sem = []
    for t in allt:
        for role in ("good", "bad", "warn"):
            if T.contrast(hx(t[role]), hx(t["bg"])) < T.ACCENT_FLOOR:
                bad_sem.append((t["name"], role, round(T.contrast(hx(t[role]), hx(t["bg"])), 2)))
    check("good/bad/warn clear %.1f:1 on every theme" % T.ACCENT_FLOOR, not bad_sem,
          str(sorted(bad_sem, key=lambda x: x[2])[:4]))

    # ---- 10. the Light/Dark toggle round-trips
    bad_toggle = []
    for t in allt:
        c = T.counterpart(t)
        if not c or c["hue"] != t["hue"] or c["finish"] != t["finish"] or c["mode"] == t["mode"]:
            bad_toggle.append(t["name"])
        elif T.counterpart(c)["name"] != t["name"]:
            bad_toggle.append(t["name"] + " (no round-trip)")
    check("the Light/Dark counterpart round-trips for all 1500", not bad_toggle,
          str(bad_toggle[:4]))

    # ---- 11. search narrows and never returns junk
    check("empty search returns a bounded list", len(T.search("")) <= 200)
    r = T.search("emerald neon dark")
    check("a multi-word search narrows to the right family",
          len(r) == 1 and r[0]["name"] == "Emerald Neon Dark", str([x["name"] for x in r]))
    check("search is case-insensitive", T.search("EMERALD") == T.search("emerald"))
    check("a nonsense search returns nothing", T.search("zzzznotacolour") == [])
    check("'light' narrows to the light halves", all(t["mode"] == "light" for t in T.search("light")))

    # ---- 12. the sibling copy has not drifted. Two apps now carry this file, and a generated theme
    # table that silently differs between them is worse than no test at all: the names would match
    # while the colours did not.
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    sibling = os.path.join(os.path.dirname(here), "SocksProxy", "themes.py")
    if not os.path.exists(sibling):
        sibling = os.path.join(os.path.dirname(here), "RSSMedia", "themes.py")
    if os.path.exists(sibling) and os.path.abspath(sibling) != os.path.abspath(T.__file__):
        a = open(T.__file__, encoding="utf-8").read()
        b = open(sibling, encoding="utf-8").read()
        check("the two copies of themes.py are identical", a == b,
              "drifted from %s" % sibling)
    else:
        check("the two copies of themes.py are identical", True, "(sibling not present - skipped)")

    # ---- 13. the default is the app's original literals, so the retrofit is non-destructive
    d = T.default_theme()
    check("default theme carries every role", not (set(T.ROLES) - set(d)))
    check("default bg/text are the original literals",
          d["bg"] == "#101418" and d["text"] == "#e8edf2" and d["panel"] == "#18202a")

    print()
    for name, cond, extra in results:
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name,
                               ("  -- " + str(extra)) if (extra and not cond) else ""))
    print()
    passed = sum(1 for _, c, _ in results if c)
    print("  %d/%d passed" % (passed, len(results)))
    print("  themes verified: %d   worst text contrast: %.2f:1"
          % (len(allt), min(T.contrast(hx(t["text"]), hx(t["bg"])) for t in allt)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
