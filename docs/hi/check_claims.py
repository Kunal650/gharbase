#!/usr/bin/env python3
"""Forbidden-claims check for the Hindi docs (Task 23).

Source of the ban list: wave1/task01-competitors.md,
"Claims we must NEVER make" (12 items), plus the project-wide
no-income-promise rule. Each banned claim is listed in English
and in likely Hindi phrasings. This script scans the *.md docs
in its own directory and fails (exit 1) if any phrase appears.

Note: phrases are banned even inside a negation, on purpose --
docs must paraphrase ("अभी तैयार नहीं है") instead of quoting
the banned claim. Run: python3 check_claims.py
"""
import pathlib
import re
import sys

FORBIDDEN = [
    # 1. first/only open-source Firebase alternative
    r"first (open[- ]source )?firebase alternative",
    r"only (open[- ]source )?firebase alternative",
    r"पहला .*firebase विकल्प", r"एकमात्र .*firebase",
    # 2. first single-file/single-binary / only backend on one laptop
    r"first single[- ](file|binary)", r"only backend that runs on",
    r"एकमात्र backend", r"पहला single",
    # 3. only self-hostable / competitors lock you in
    r"only self[- ]hostable", r"competitors lock you in",
    r"एकमात्र self[- ]host", r"बाकी सब.*बंध[ाे] (देते|रखते)",
    # 4. no one else supports Hindi
    r"no one else supports hindi", r"only hindi backend",
    r"कोई और हिंदी नहीं", r"एकमात्र हिंदी backend",
    # 5. free forever / zero cost (unqualified)
    r"free forever", r"zero cost", r"completely free",
    r"हमेशा मुफ़्त", r"हमेशा मुफ्त", r"बिल्कुल मुफ़्त", r"बिल्कुल मुफ्त",
    r"कोई खर्च नहीं", r"खर्च शून्य है",
    # 6. more secure / production-ready / enterprise-grade
    r"more secure", r"production[- ]ready", r"enterprise[- ]grade",
    r"bank[- ]grade security", r"military[- ]grade",
    r"सबसे सुरक्षित", r"पूरी तरह सुरक्षित", r"100% सुरक्षित",
    # 7. faster / scales better (no benchmarks exist)
    r"\bfaster\b", r"scales better", r"blazing",
    r"सबसे तेज़", r"सबसे तेज",
    # 8. replaces Supabase/Appwrite/Firebase, feature parity
    r"replaces (supabase|appwrite|firebase)",
    r"feature[- ]parity",
    r"(supabase|firebase|appwrite) का विकल्प है$",
    # 9. offline sync solved
    r"offline sync solved", r"sync problem solved",
    r"offline sync हल हो गया", r"sync की समस्या हल",
    # 10. OTP login included free
    r"otp login included free", r"free otp",
    r"मुफ़्त otp", r"मुफ्त otp", r"otp मुफ़्त", r"otp मुफ्त",
    # 11. invented user/revenue/star counts
    r"thousands of users", r"हज़ारों users", r"हजारों users",
    r"लाखों users",
    # 12. 10,000 agents implying simultaneity
    r"10,?000 agents built", r"10000 agents built",
    r"10,?000 agent.*एक साथ काम कर रहे",
    # project rule: no income promises
    r"guaranteed income", r"earn ₹?\d+.*(per|/)(month|day)",
    r"कमाई की गारंटी", r"पक्की कमाई", r"रोज़ की कमाई पक्की",
    r"हर महीने .*कमाएँगे", r"income पक्की",
]

def main(argv=None) -> int:
    # Default: the Hindi docs beside this script. Extra args are files or
    # directories (scanned recursively for *.md), so the same ban list
    # covers the release/contact packs: check_claims.py . docs CHANGELOG.md
    args = sys.argv[1:] if argv is None else argv
    if not args:
        docs = sorted(pathlib.Path(__file__).parent.glob("*.md"))
    else:
        docs = []
        for a in args:
            p = pathlib.Path(a)
            docs.extend(sorted(p.rglob("*.md")) if p.is_dir() else [p])
        docs = sorted(set(docs))
    if not docs:
        print("FAIL: no .md docs found to check")
        return 1
    hits = 0
    # Audit6 L17: the FAQ quotes the board count; a stale number
    # (144 while the board said 180) passed this checker. When the
    # generated BOARD.md is findable from the FAQ's tree, the quoted
    # count must match it exactly.
    for doc in docs:
        if doc.name != "15-faq.md":
            continue
        board = doc.parent.parent.parent / "public" / "BOARD.md"
        if not board.is_file():
            continue
        m_board = re.search(r"\*\*(\d[\d,]*) / 10,000 tasks passed",
                            board.read_text(encoding="utf-8"))
        text = doc.read_text(encoding="utf-8")
        m_faq = re.search(r"board पर ([\d,]+)/10,000", text)
        if m_board and m_faq and int(m_faq.group(1).replace(",", "")) \
                != int(m_board.group(1).replace(",", "")):
            print(f"HIT {doc.name}: stale board count "
                  f"{m_faq.group(1)} != BOARD.md {m_board.group(1)}")
            hits += 1
    for doc in docs:
        text = doc.read_text(encoding="utf-8")
        for pat in FORBIDDEN:
            for m in re.finditer(pat, text, flags=re.IGNORECASE | re.MULTILINE):
                line = text[: m.start()].count("\n") + 1
                print(f"HIT {doc.name}:{line}: /{pat}/ -> {m.group(0)!r}")
                hits += 1
    if hits:
        print(f"FAIL: {hits} forbidden-claim hit(s) in {len(docs)} docs")
        return 1
    print(f"PASS: 0 forbidden-claim phrases in {len(docs)} docs "
          f"({', '.join(d.name for d in docs)}); "
          f"{len(FORBIDDEN)} patterns checked")
    return 0

if __name__ == "__main__":
    sys.exit(main())
