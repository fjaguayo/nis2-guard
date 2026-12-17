# Working on nis2-guard

This repository is the `nis2-guard` skill itself: instructions for Claude (`nis2-guard/SKILL.md`),
a multi-framework scanner (`nis2-guard/scripts/nis2_scan.py`, Python standard library only),
article mappings (`nis2-guard/references/`) and templates for users (`nis2-guard/templates/`).
The proactive template for other projects is `nis2-guard/templates/CLAUDE.md`, not this file.

When you change this repository:

1. **Apply the `nis2-guard` skill to your own changes** (NIS2, GDPR, AI Act, DORA): no secrets,
   no new dependencies in the scanner, actions pinned to commit SHAs.
2. **Every new or changed rule** needs a framework, the article it relates to, a positive test
   and a negative test in `nis2-guard/tests/test_scanner.py`. Update the rule tables in
   `nis2-guard/README.md` and the matching file in `nis2-guard/references/`.
3. **Run the tests:** `python -m unittest discover -s nis2-guard/tests -v`
4. **Rebuild `nis2-guard-skill.zip`** from the `nis2-guard/` folder (without `__pycache__`)
   whenever anything inside that folder changes, so the release matches the source.
5. **Regulatory honesty:** never write that the tool or a project "complies" with a framework.
   It helps align code with technical measures; it does not certify compliance.
