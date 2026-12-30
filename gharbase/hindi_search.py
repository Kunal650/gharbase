"""Hindi-aware search expansion (Wave 14, Task 111 of 10,000).

This module powers the opt-in ``search_hi`` filter operator. The exact
operators (``contains`` / ``search``) are untouched: nukta and matra
distinctions stay exact there, so "किला" still does not match "क़िला".

``search_hi`` is the forgiving mode a dukaan/school/NGO user expects:

- **Synonym pairs** for common words: किताब = पुस्तक, दुकान = shop,
  पानी = जल, स्कूल = विद्यालय, उधार = udhaar, ...
- **Nukta-aware optional fold**: क़िला / किला / क़िला (precomposed) all
  fold to one form, so any spelling finds any spelling. The fold also
  unifies chandrabindu/anusvara (गाँव = गांव), Devanagari digits
  (१०० = 100), zero-width joiners, and Latin case. Audit22 data-L5
  added: Latin diacritics (café = cafe, combining marks after a
  Latin base only -- Devanagari marks are never stripped), ॐ = ओम,
  and Arabic-Indic / Eastern Arabic-Indic digits (١٠٠ = ۱۰۰ = 100).
  Limit: folded shadow/FTS rows written before this fold keep the
  old folded form until the row is rewritten or the shadow is
  rebuilt, so café/ॐ/١٠٠ in old searchable columns may miss until
  then; exact ``contains`` is untouched either way.
  Audit23 data-L2 added: anusvara ↔ homorganic nasal-conjunct
  spellings meet (संगीत = सङ्गीत, अंक = अङ्क, मुंबई = मुम्बई,
  कंप्यूटर = कम्प्यूटर, पंजाब = पञ्जाब, हिंदी = हिन्दी) by
  folding nasal + halant before a same-varga consonant to
  anusvara. Geminate nasals are NOT folded (अन्न, सम्मान stay
  themselves). Same shadow-rebuild limit: rows folded before
  this change keep the conjunct form in the shadow until
  rewritten/rebuilt, so an anusvara query may miss an old
  conjunct-spelled searchable row until then (a conjunct
  query folds to anusvara and can likewise miss it); exact
  ``contains`` is untouched either way.
  Audit24 data-L4 added: the other Indic digit blocks
  (Bengali ১০০, Punjabi/Gurmukhi ੧੦੦, Gujarati, Oriya,
  Tamil, Telugu, Kannada, Malayalam, Sinhala) and fullwidth
  digits/letters (１２３, ＡＢＣ) fold to ASCII like
  Devanagari digits. Same shadow-rebuild limit for rows
  folded before this change.
  Audit25 data-L4 added: Latin letters with no NFD
  decomposition (ł in Łódź, ø, đ, æ, œ, ß and kin) fold to
  their ASCII spelling, and Latin ligatures (ﬁle) unfold,
  so lodz/file meet Łódź/ﬁle. Same shadow-rebuild limit:
  a row folded before this change keeps ł/ﬁ in its shadow
  until rewritten/rebuilt. Conjunct transliteration
  spellings meet query-side instead (ज्ञानी = ग्यानी,
  क्षत्रिय = छत्रिय as expand_term variants), so no
  stored fold changes and no rebuild is owed for those.
- **Hinglish transliteration lite**: common words typed in Roman
  (kitab, dukaan, mohalla, grahak) match the Devanagari form and
  vice versa. This is a fixed dictionary of common words, NOT a
  general transliterator -- an unknown Roman word only matches itself.
- **Stemming lite**: a trailing ा/े/ी/ो/ों (or Roman a/e/i) also tries
  the stem, so लड़का finds लड़के/लड़की and bachcha finds bachche.
  Audit24 data-L4 added the plural/oblique endings: किताबें /
  दुकानें try किताब / दुकान, लड़कियाँ / लड़कियों try लड़की,
  माताओं tries माता, घरों tries घर, and a stem that is itself
  a synonym-group word brings its group (किताबें also tries
  पुस्तक). This can over-match (सीता also tries सीत, so
  सीताफल can match); that is why it only happens in this
  opt-in mode, never in exact search.
- **Short Latin forms match whole words only** (Audit3 S-2): a
  folded Latin needle of <= 4 letters (``bus``, ``tel``, ``shop``)
  must appear as a whole word, so searching बस does not match
  "business centre" via the ``bus`` synonym. Longer needles and
  Devanagari needles still match as substrings (stemming above);
  use exact ``contains`` when a substring is really wanted.

Honest limits: the dictionary is small and hand-written; there is no
ranking, no fuzzy/typo tolerance beyond the folds above, and no
general transliteration. On searchable columns ``search_hi`` runs on
a folded shadow + FTS5 trigram index maintained by table_api
(Task 140) and verifies exactly on the stored folded text; hidden /
searchable=False columns keep a folded scan over the rows the actor
may already see. Owner clause unchanged either way.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Optional

__all__ = ["fold_text", "expand_term", "MAX_VARIANTS_PER_TERM",
           "SYNONYM_GROUPS", "is_short_latin_needle",
           "SHORT_LATIN_MAX_LEN", "contains_word_boundary"]

# Audit3 S-2: folded Latin needles up to this length need a word
# boundary; as substrings they over-match unrelated English words
# (bus in business, tel in hotel, car in card).
SHORT_LATIN_MAX_LEN = 4

MAX_VARIANTS_PER_TERM = 24

# Precomposed nukta letters -> base letter (U+0958..U+095F, plus
# Audit21 data-L3: U+0929/U+0931/U+0934, which NFC composes from
# न/र/ळ + combining nukta -- without them ऩगर/ऱाम never folded to
# नगर/राम and search_hi missed the other spelling).
_NUKTA_PRECOMPOSED = {
    0x0958: "क", 0x0959: "ख", 0x095A: "ग", 0x095B: "ज",
    0x095C: "ड", 0x095D: "ढ", 0x095E: "फ", 0x095F: "य",
    0x0929: "न", 0x0931: "र", 0x0934: "ळ",
}
_NUKTA = "़"          # U+093C combining nukta
_CHANDRABINDU = "ँ"   # U+0901
_ANUSVARA = "ं"       # U+0902
_DEVANAGARI_DIGITS = {0x0966 + i: str(i) for i in range(10)}
# Audit22 data-L5: Arabic-Indic (U+0660..) and Eastern
# Arabic-Indic (U+06F0..) digits fold like Devanagari digits.
_ARABIC_INDIC_DIGITS = {0x0660 + i: str(i) for i in range(10)}
_EASTERN_ARABIC_INDIC_DIGITS = {0x06F0 + i: str(i)
                                for i in range(10)}
# Audit24 data-L4: the other Indic digit blocks and
# fullwidth digits/letters fold to ASCII too -- a Bengali
# ১০০, Punjabi ੧੦੦ or fullwidth １２３ query missed a stored
# "100", and fullwidth ＡＢＣ missed "abc". Block starts:
# Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu,
# Kannada, Malayalam, Sinhala (Lith), fullwidth.
_INDIC_DIGIT_BLOCKS = (0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6,
                       0x0C66, 0x0CE6, 0x0D66, 0x0DE6, 0xFF10)
_INDIC_DIGITS = {start + i: str(i)
                 for start in _INDIC_DIGIT_BLOCKS
                 for i in range(10)}
_FULLWIDTH_LETTERS = {
    **{0xFF21 + i: chr(ord("a") + i) for i in range(26)},
    **{0xFF41 + i: chr(ord("a") + i) for i in range(26)},
}
# Audit25 data-L4: Latin letters NFD does not decompose
# (ł/Ł in Łódź never folded, so lodz missed it while ó/ź
# folded) and Latin ligatures (ﬁle missed file). Fold to
# the ASCII spelling a user types; both cases map to the
# lowercase form (the fold lowercases after translate).
_LATIN_NONDECOMPOSING = {
    0x0142: "l", 0x0141: "l",    # ł Ł
    0x00F8: "o", 0x00D8: "o",    # ø Ø
    0x0111: "d", 0x0110: "d",    # đ Đ
    0x00F0: "d", 0x00D0: "d",    # ð Ð
    0x00FE: "th", 0x00DE: "th",  # þ Þ
    0x00E6: "ae", 0x00C6: "ae",  # æ Æ
    0x0153: "oe", 0x0152: "oe",  # œ Œ
    0x00DF: "ss",                # ß
    0x0127: "h", 0x0126: "h",    # ħ Ħ
    0x014B: "n", 0x014A: "n",    # ŋ Ŋ
    0xFB00: "ff", 0xFB01: "fi", 0xFB02: "fl",
    0xFB03: "ffi", 0xFB04: "ffl", 0xFB05: "st",
    0xFB06: "st",
}
_OM = 0x0950  # ॐ -> ओम
_ZERO_WIDTH = {"​", "‌", "‍", "﻿"}

# Task 255: the same per-character fold as a str.translate table.
# The old Python loop folded ~2-3 MB/s, which made the search_hi
# fallback scan pathological on big text (load v6: 32-51 s); the
# C translate is far faster on Latin text and ~2x on Devanagari
# (NFC normalisation dominates there). Semantics are identical --
# pinned by the equivalence test in
# tests/test_search_hi_budget_task255.py.
_FOLD_TABLE = dict(_NUKTA_PRECOMPOSED)
_FOLD_TABLE.update(_DEVANAGARI_DIGITS)
_FOLD_TABLE.update(_ARABIC_INDIC_DIGITS)
_FOLD_TABLE.update(_EASTERN_ARABIC_INDIC_DIGITS)
_FOLD_TABLE.update(_INDIC_DIGITS)
_FOLD_TABLE.update(_FULLWIDTH_LETTERS)
_FOLD_TABLE.update(_LATIN_NONDECOMPOSING)
_FOLD_TABLE[_OM] = "ओम"
_FOLD_TABLE[ord(_NUKTA)] = None
_FOLD_TABLE[ord(_CHANDRABINDU)] = _ANUSVARA
for _zw in _ZERO_WIDTH:
    _FOLD_TABLE[ord(_zw)] = None


# Audit22 data-L5: Latin diacritic stripping. Only combining
# marks in the Latin diacritical ranges, and only when the base
# character before them is Latin -- a Devanagari base (or any
# other script) keeps its marks, so nukta/matra handling above
# is never undone here. Precomposed Latin letters (é) reach the
# mark through NFD; the result is re-NFC'd so Devanagari in the
# same string recomposes exactly as before.
_LATIN_MARK_RANGES = ((0x0300, 0x036F), (0x1AB0, 0x1AFF),
                      (0x1DC0, 0x1DFF), (0x20D0, 0x20FF),
                      (0xFE20, 0xFE2F))
_LATIN_BASE_RANGES = ((0x0041, 0x005A), (0x0061, 0x007A),
                      (0x00C0, 0x024F), (0x1E00, 0x1EFF),
                      (0x2C60, 0x2C7F), (0xA720, 0xA7FF),
                      (0xAB30, 0xAB6F))
# Fast-path trigger: text with no Latin-extended letter and no
# Latin combining mark cannot change, so Devanagari/ASCII text
# (the hot shadow/scan path) never pays for NFD + the loop.
_LATIN_DIACRITIC_RE = re.compile(
    "[\u00c0-\u024f\u0300-\u036f\u1ab0-\u1aff"
    "\u1dc0-\u1dff\u1e00-\u1eff\u20d0-\u20ff"
    "\u2c60-\u2c7f\ua720-\ua7ff\uab30-\uab6f"
    "\ufe20-\ufe2f]")


def _in_ranges(codepoint, ranges):
    return any(lo <= codepoint <= hi for lo, hi in ranges)


def _strip_latin_diacritics(text):
    if not _LATIN_DIACRITIC_RE.search(text):
        return text
    out = []
    base_is_latin = False
    for ch in unicodedata.normalize("NFD", text):
        cp = ord(ch)
        if base_is_latin and _in_ranges(cp, _LATIN_MARK_RANGES):
            continue
        out.append(ch)
        if not unicodedata.combining(ch):
            base_is_latin = _in_ranges(cp, _LATIN_BASE_RANGES)
    return unicodedata.normalize("NFC", "".join(out))


# Audit23 data-L2: anusvara <-> homorganic nasal-conjunct fold.
# The explicit spelling writes the varga nasal + halant before a
# same-varga consonant (सङ्गीत, मुम्बई, पञ्जाब); the common
# spelling writes anusvara (संगीत, मुंबई, पंजाब). Fold the
# explicit form TO anusvara (the canonical side; anusvara input
# is already canonical, and chandrabindu already folds there).
# Only homorganic pairs fold: a non-homorganic nasal conjunct
# (सन्मान) and a geminate nasal (अन्न, सम्मान -- following
# consonant IS the nasal) keep their form, so distinct words
# are not merged. Semivowel/sibilant varga neighbours count
# (य/श palatal, र/ष retroflex, ल/स dental, व labial), so
# सञ्शय-type spellings meet संशय too. Halant before a vowel,
# a space or end-of-text never folds.
_NASAL_VARGAS = (
    ("ङ", "कखगघ"),      # velar
    ("ञ", "चछजझयश"),    # palatal
    ("ण", "टठडढरष"),    # retroflex (ड़/ढ़ nukta already dropped)
    ("न", "तथदधलस"),    # dental
    ("म", "पफबभव"),      # labial
)
_NASAL_CONJUNCT_RE = re.compile(
    "(" + "|".join(
        re.escape(nasal) + "्(?=[" + consonants + "])"
        for nasal, consonants in _NASAL_VARGAS) + ")")


def _fold_nasal_conjuncts(text):
    if "्" not in text:
        return text  # fast path: no halant, nothing can fold
    return _NASAL_CONJUNCT_RE.sub(_ANUSVARA, text)


def fold_text(value):
    """Fold text for forgiving comparison. None stays None (SQL NULL).

    Nukta removed (क़ -> क, precomposed क़ -> क), chandrabindu ->
    anusvara, homorganic nasal + halant -> anusvara (सङ्गीत ->
    संगीत), Devanagari/Arabic-Indic/other Indic/fullwidth
    digits and fullwidth letters -> ASCII, ॐ -> ओम,
    Latin diacritics stripped (café -> cafe), zero-width
    characters dropped, Latin lower-cased. Matras are NOT
    folded: कि != की,
    and किला vs क़िला only meet because the nukta is dropped here --
    exact search never calls this.
    """
    if value is None:
        return None
    # Fuzz round 15 (Task 420): SQLite hands this UDF str/int/float/
    # bytes/None. Numeric values fold to their text (searchable);
    # blobs and absurd shapes (bool/list/dict/NaN) fold to NULL
    # instead of str() nonsense like "b'x'" or "['x']".
    if type(value) not in (str, int, float):
        # Fuzz round 34: evil str subclass folded verbatim.
        return None
    # Audit17 data-L14: inf folded to the text "inf" and an
    # absurd int (10**5000) crashed str() on the digit limit;
    # both are absurd shapes and fold to NULL like NaN. SQLite
    # int64/finite-real inputs are unaffected.
    if isinstance(value, float) and (
            value != value or value in (float("inf"),
                                        float("-inf"))):
        return None
    if isinstance(value, int) and value.bit_length() > 4096:
        return None
    # Fuzz round 7: lone surrogates cannot encode/store; drop them
    # at fold time so folded text is always UTF-8 clean. Fuzz
    # round 29: errors="replace" folded a surrogate-only term to
    # the needle "?", matching literal question marks; drop means
    # ignore, so such a term folds to empty and expands to [].
    text = unicodedata.normalize(
        "NFC", str(value).encode("utf-8", errors="ignore")
        .decode("utf-8"))
    return _fold_nasal_conjuncts(_strip_latin_diacritics(
        text.translate(_FOLD_TABLE).lower()))


# Hand-written common-word groups: Devanagari + Hinglish + the English
# word a user might type. Small on purpose; every group is a claim we
# can defend. Lookup is by folded form, so nukta spellings need not be
# listed twice (बाज़ार/बाजार fold to the same key).
SYNONYM_GROUPS = (
    ("किताब", "पुस्तक", "kitab", "kitaab", "pustak", "book"),
    ("दुकान", "dukaan", "dukan", "shop"),
    ("घर", "मकान", "ghar", "makaan", "makan", "home", "house"),
    ("पानी", "जल", "paani", "pani", "jal", "water"),
    ("स्कूल", "विद्यालय", "school", "vidyalaya", "vidyalay"),
    ("अस्पताल", "दवाखाना", "hospital", "aspatal", "dawakhana"),
    ("दवाई", "दवा", "dawai", "dava", "medicine"),
    ("पैसा", "रुपया", "रुपये", "paisa", "paise", "rupya", "rupaye",
     "money"),
    ("ग्राहक", "grahak", "customer"),
    ("उधार", "udhaar", "udhar"),
    ("बाजार", "bazaar", "bazar", "market"),
    ("गाँव", "gaon", "gaanv", "village"),
    ("शहर", "shahar", "sheher", "city"),
    ("खाना", "भोजन", "khana", "bhojan", "food"),
    ("चाय", "chai", "chaay", "tea"),
    ("दूध", "doodh", "dudh", "milk"),
    ("बच्चा", "बच्चे", "बच्ची", "bachcha", "bachche", "baccha", "child",
     "children"),
    ("लड़का", "लड़के", "ladka", "ladke", "boy"),
    ("लड़की", "ladki", "girl"),
    ("नाम", "naam", "name"),
    ("मोहल्ला", "mohalla", "mohallah"),
    ("किला", "kila", "qila", "fort"),
    ("फोन", "phone", "fon"),
    ("मोबाइल", "mobile"),
    ("फाइल", "file"),
    ("हिंदी", "हिन्दी", "hindi"),
    ("धन्यवाद", "शुक्रिया", "dhanyavaad", "shukriya", "thanks"),
    ("सुबह", "subah", "morning"),
    ("शाम", "shaam", "sham", "evening"),
    ("रात", "raat", "night"),
    ("आज", "aaj", "today"),
    ("कल", "kal"),
    ("नया", "नई", "नए", "naya", "nayi", "naye", "new"),
    ("पुराना", "पुरानी", "पुराने", "purana", "purani", "old"),
    ("बड़ा", "बड़ी", "बड़े", "bada", "badi", "big"),
    ("छोटा", "छोटी", "छोटे", "chhota", "chhoti", "small"),
    ("अच्छा", "अच्छी", "accha", "achha", "good"),
    ("मदद", "सहायता", "madad", "sahayata", "help"),
    ("कीमत", "दाम", "keemat", "daam", "price"),
    ("सामान", "samaan", "saman", "goods"),
    ("किराना", "kirana", "grocery"),
    ("आटा", "aata", "atta", "flour"),
    ("चावल", "chawal", "rice"),
    ("चीनी", "cheeni", "sugar"),
    ("नमक", "namak", "salt"),
    ("तेल", "tel", "oil"),
    ("कपड़ा", "कपड़े", "kapda", "kapde", "clothes"),
    ("जूता", "जूते", "joota", "joote", "shoes"),
    ("दरवाजा", "darwaza", "door"),
    ("खिड़की", "khidki", "window"),
    ("रास्ता", "सड़क", "rasta", "sadak", "road"),
    ("गाड़ी", "gaadi", "gadi", "vehicle", "car"),
    ("बस", "bus"),
    ("ट्रेन", "train"),
    ("माँ", "माता", "maa", "mata", "mother"),
    ("पिता", "बाप", "pita", "baap", "father"),
    ("भाई", "bhai", "brother"),
    ("बहन", "behen", "bahan", "sister"),
    ("दोस्त", "मित्र", "dost", "mitra", "friend"),
    ("शिक्षक", "अध्यापक", "shikshak", "adhyapak", "teacher"),
    ("छात्र", "विद्यार्थी", "chhatra", "vidyarthi", "student"),
    ("डॉक्टर", "doctor"),
    ("मरीज", "mareez", "patient"),
    ("दर्द", "dard", "pain"),
    ("बुखार", "bukhar", "fever"),
    ("कहानी", "kahani", "story"),
    ("गाना", "gaana", "gana", "song"),
    ("फिल्म", "film", "movie"),
    ("काम", "कार्य", "kaam", "karya", "work"),
    ("कुर्सी", "kursi", "chair"),
    ("मेज", "mez", "table"),
    ("कमरा", "kamra", "room"),
    ("रसोई", "rasoi", "kitchen"),
    ("बिजली", "bijli", "electricity"),
    ("बारिश", "baarish", "barish", "rain"),
    ("धूप", "dhoop", "sunlight"),
    ("हवा", "hawa", "air", "wind"),
    ("आग", "aag", "fire"),
    ("जमीन", "zameen", "jameen", "land"),
    ("खेत", "khet", "farm", "field"),
    ("फसल", "fasal", "crop"),
    ("बीज", "beej", "seed"),
    ("खाद", "khaad", "fertilizer"),
    ("किसान", "kisan", "farmer"),
    ("मजदूर", "mazdoor", "majdoor", "worker", "labour"),
    ("मालिक", "maalik", "malik", "owner"),
    ("कर्मचारी", "karmchari", "employee", "staff"),
    ("हिसाब", "hisaab", "hisab", "account"),
    ("बिल", "bill"),
    ("रसीद", "raseed", "receipt"),
    ("नकद", "nakad", "cash"),
    ("बैंक", "bank"),
    ("खाता", "khaata", "khata"),
    ("जमा", "jama", "deposit"),
    ("खर्च", "kharch", "expense"),
    ("बचत", "bachat", "saving", "savings"),
    ("कर्ज", "karz", "loan", "debt"),
    ("ब्याज", "byaaj", "interest"),
    ("तारीख", "taareekh", "tarikh", "date"),
    ("समय", "samay", "time"),
    ("हफ्ता", "hafta", "week"),
    ("महीना", "maheena", "mahina", "month"),
    ("साल", "saal", "year"),
    ("जन्मदिन", "janmdin", "birthday"),
    ("शादी", "shaadi", "shadi", "wedding", "marriage"),
    ("त्योहार", "tyohar", "festival"),
    ("मंदिर", "mandir", "temple"),
    ("मस्जिद", "masjid", "mosque"),
    ("गिरजाघर", "चर्च", "church"),
    ("पढ़ाई", "padhai", "study"),
    ("परीक्षा", "pareeksha", "pariksha", "exam"),
    ("नंबर", "number"),
    ("पता", "pata", "address"),
    ("सूची", "soochi", "list"),
    ("कागज", "kaagaz", "kagaz", "paper"),
    ("कलम", "kalam", "pen"),
    ("थैला", "बैग", "thaila", "bag"),
    ("चाबी", "chaabi", "chabi", "key"),
    ("ताला", "taala", "tala", "lock"),
    ("मैदान", "maidan", "ground"),
    ("गली", "gali", "lane"),
    ("चौक", "chowk", "chauk"),
    ("पुल", "pul", "bridge"),
    ("नदी", "nadi", "river"),
    ("तालाब", "talaab", "talab", "pond"),
    ("छत", "chhat", "roof"),
    ("आँगन", "aangan", "courtyard"),
    ("दुकानदार", "dukandaar", "dukandar", "shopkeeper"),
)

# folded form -> group (first group wins; groups are disjoint by design)
_GROUP_INDEX: dict[str, tuple] = {}
for _group in SYNONYM_GROUPS:
    for _word in _group:
        _GROUP_INDEX.setdefault(fold_text(_word), _group)


def _stem_variants(word: str) -> list[str]:
    """Stemming lite: drop a final vowel ending, keep a usable stem.

    Audit24 data-L4: plural/oblique endings against singular
    stored text missed -- किताबें/दुकानें (ें), लड़कियाँ/
    लड़कियों (ियाँ/ियों folded ियां/ियों, back to the ी
    singular), माताओं (ओं), कन्याएँ (एँ folded एं), घरों
    (ों on a short stem). ``word`` is already folded, so
    chandrabindu spellings arrive with anusvara. Guards keep
    a usable stem (हैं/में/जाएँ gain no variant), and the
    original word always stays a needle, so a stem that
    over-matches is the documented stemming-lite trade."""
    if type(word) is not str:
        return []  # fuzz round 15+34: absurd/evil shape, no stems
    out = []
    if len(word) >= 5 and word.endswith(("ियां", "ियों")):
        out.append(word[:-4] + "ी")
    if len(word) >= 5 and word.endswith(("ें", "एं", "ओं")):
        out.append(word[:-2])
    if len(word) >= 4 and word.endswith("ों"):
        out.append(word[:-2])
    if len(word) >= 4 and word[-1] in "ाेी":
        out.append(word[:-1])
    if len(word) >= 5 and word.isascii() and word[-1] in "aei":
        out.append(word[:-1])
    return list(dict.fromkeys(out))


# Audit25 data-L4: conjunct transliteration spellings.
# ज्ञ is spoken/written ग्य (ज्ञानी = ग्यानी) and क्ष is
# written छ (क्षत्रिय = छत्रिय); neither met the other
# spelling. Query-side variants only -- the stored fold
# is unchanged, so no shadow rebuild is owed and a stored
# ज्ञानी is not rewritten to match every ग्य query word
# beyond the variant needle itself. Both directions
# variant, so either spelling finds either. A word with
# छ gains a क्ष variant (छात्र also tries क्षात्र): the
# documented search_hi over-match trade, exact contains
# untouched.
_CONJUNCT_VARIANT_PAIRS = (("ज्ञ", "ग्य"), ("क्ष", "छ"))


def _conjunct_variants(word: str) -> list[str]:
    if type(word) is not str:
        return []
    out = []
    for conjunct, spoken in _CONJUNCT_VARIANT_PAIRS:
        if conjunct in word:
            out.append(word.replace(conjunct, spoken))
        if spoken in word:
            out.append(word.replace(spoken, conjunct))
    return list(dict.fromkeys(out))


def is_short_latin_needle(needle: str) -> bool:
    """True for a folded needle that must match as a whole word.

    ASCII letters only, length <= SHORT_LATIN_MAX_LEN. Digits and
    longer words keep substring matching (100 in 1000 is the
    forgiving behaviour users expect from search_hi)."""
    return (type(needle) is str
            and 0 < len(needle) <= SHORT_LATIN_MAX_LEN
            and needle.isascii() and needle.isalpha())


def contains_word_boundary(text, needle) -> int:
    """1 when folded ``needle`` occurs in folded ``text`` as a whole
    word, else 0 (Audit9 data-M1).

    Same semantics as the old GLOB shapes (``bus`` alone, or bounded
    by a non-[a-z0-9] character on each side; both inputs are
    already folded/lower-cased). NULL text/needle is 0, matching
    the old NULL-propagating comparison in a WHERE.

    Audit19 data-M3: the Audit9 ``str.find`` walk advanced one
    character per failed candidate in Python, so dense
    near-match text (100 rows of ``"a"*10000``, needle ``aaa``)
    cost ~2.5 s in list_rows while charged as an instr verify.
    A C regex with fixed-width lookarounds judges every
    position in C instead: same verdicts (needle escaped, so
    it stays literal), linear in text length for the short
    Latin needles (<= 4 letters) this is called with, and
    ~15 ms/MB measured on the dense shape vs ~500 ms/MB for
    the Python walk. table_api charges short-Latin needles
    at SHORT_LATIN_WORD_SCAN_FACTOR so the scan budget
    reflects the regex verify, not an instr."""
    if type(text) is not str or type(needle) is not str \
            or not needle:
        return 0  # fuzz round 34: evil text/needle never matches
    return 1 if re.search(
        r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])",
        text) else 0


def expand_term(term: str) -> list[str]:
    """All folded needles one search_hi term should try, capped.

    The original term (folded) always comes first, then its synonym
    group, then stemming-lite variants. Audit24 data-L4: a
    stem that is itself a synonym-group word brings its
    group too (किताबें -> किताब -> पुस्तक, लड़कियों ->
    लड़की -> girl), and those synonyms' stems follow.
    Every needle is already folded, ready to verify against
    ``gb_hi_fold(column)``.
    """
    if type(term) is not str or len(term) > 2000:
        # fuzz round 15: a search term is not a document; an
        # unbounded needle only bloats every scan charge.
        raise ValueError("search term must be text")
    folded = fold_text(term.strip())
    if not folded:
        return []
    seen: dict[str, None] = {}

    def add(word: Optional[str]) -> None:
        if word:
            seen.setdefault(fold_text(word), None)

    add(folded)
    group = _GROUP_INDEX.get(folded)
    if group:
        for word in group:
            add(word)
    # Audit25 data-L4: conjunct variants of the term and
    # its synonyms, before stemming so variant stems
    # (ग्यानी -> ग्यान, ज्ञानी -> ज्ञान) are tried too.
    for word in list(seen):
        for variant in _conjunct_variants(word):
            add(variant)
    stems = []
    for word in list(seen):
        for stem in _stem_variants(word):
            if fold_text(stem) not in seen:
                stems.append(stem)
            add(stem)
    # Synonym groups of the stems, then their stems. Bounded
    # by the group sizes and the variant cap below; the stem
    # itself is already a needle before its group, so the
    # cap can only drop synonym tail, never the stem.
    synonym_stems = []
    for stem in stems:
        stem_group = _GROUP_INDEX.get(fold_text(stem))
        if not stem_group:
            continue
        for word in stem_group:
            if fold_text(word) not in seen:
                synonym_stems.append(word)
            add(word)
    for word in synonym_stems:
        for stem in _stem_variants(fold_text(word)):
            add(stem)
    return list(seen)[:MAX_VARIANTS_PER_TERM]
