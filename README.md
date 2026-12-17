# nis2-guard

[![Compliance scan](https://github.com/fjaguayo/nis2-guard/actions/workflows/nis2-scan.yml/badge.svg)](https://github.com/fjaguayo/nis2-guard/actions/workflows/nis2-scan.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

**EU security and compliance review for your code, inside Claude.**
A Claude skill and a dependency-free scanner that check code against the technical side of
**NIS2, GDPR, the AI Act and DORA**, and point every finding to the article it affects and
to the fix.

Most compliance tools stop at the policy layer: "we have a supply chain security policy".
nis2-guard works one level down, where you can see whether the code and the pipeline
actually do what the policy says.

## Why

- **For developers:** you get findings you can act on in the editor (file, line, what to
  change), not a questionnaire.
- **For CTOs and security leads:** each finding is mapped to NIS2 Art. 21, so the evidence
  you collect from code lines up with how auditors and management read the directive.
- **For teams using Claude:** Claude applies it on its own while you code, so new code
  starts out secure instead of being fixed in review.

## What it covers

38 rules across four frameworks. Shared rules count once and are tagged with every
framework they touch.

| Framework | Regulation | What it looks for in code |
|-----------|------------|---------------------------|
| **NIS2** | Directive (EU) 2022/2555, Art. 21 and 23 | Hardcoded secrets, disabled TLS verification, legacy TLS, weak crypto, injection, unsafe JWT, CORS, Docker, CI/CD and supply chain (lockfiles, pinned actions, SBOM, dependency scanning), incident readiness |
| **GDPR** | Regulation (EU) 2016/679 | Personal data in logs, fast password hashing, sensitive columns in plain text, missing erasure path, trackers without consent, personal data sent to AI APIs |
| **AI Act** | Regulation (EU) 2024/1689 | Missing AI disclosure, no audit log of AI calls, prompt injection risk, model output executed, high-risk use without human approval |
| **DORA** | Regulation (EU) 2022/2554 | External calls without timeouts, payment SDKs without retries, missing health checks |

The full rule list, with severities and article mappings, is in
[`nis2-guard/README.md`](./nis2-guard/README.md#what-it-checks).

## Quick start

### Claude Code

From the root of your project, with this repository cloned at `path/to/nis2-guard`:

```bash
mkdir -p .claude/skills
cp -r path/to/nis2-guard/nis2-guard .claude/skills/
# Proactive mode (optional): delete the frameworks that do not apply to you
cp .claude/skills/nis2-guard/templates/CLAUDE.md ./CLAUDE.md
```

From then on Claude Code applies the skill on every coding, review or architecture
request, even when you never mention a regulation.

### Claude.ai (web or desktop)

1. Download `nis2-guard-skill.zip` from the [latest release](https://github.com/fjaguayo/nis2-guard/releases/latest).
2. Upload it in **Customize > Skills**.
3. Optional: create a Project and paste [`PROJECT_INSTRUCTIONS.md`](./PROJECT_INSTRUCTIONS.md)
   into its instructions so Claude reviews code proactively.

### Scanner on its own

Python 3.9+, standard library only. No install step.

```bash
# NIS2 only (default), Markdown report to stdout
python nis2-guard/scripts/nis2_scan.py .

# All four frameworks, Markdown report
python nis2-guard/scripts/nis2_scan.py . --framework all --format md --output nis2-report.md

# JSON for tooling, fail on high-severity findings
python nis2-guard/scripts/nis2_scan.py . --framework all --format json --output report.json --fail-on high
```

### CI

Copy [`nis2-guard/templates/nis2-scan.yml`](./nis2-guard/templates/nis2-scan.yml) to
`.github/workflows/`. It runs a full scan on every push and pull request, fails the build
on high-severity findings and uploads the report as an artifact. Its actions are pinned to
commit SHAs.

## Example

```python
import ssl, requests

ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
r = requests.get("https://api.example.com/users", verify=False)
print(f"login ok for {user.email}")
```

```markdown
### [HIGH] DORA-WEAK-TLS-VERSION (NIS2 Art. 21(2)(h) · GDPR Art. 32 · DORA Art. 9)
A legacy protocol (SSLv3, TLS 1.0 or TLS 1.1) is explicitly allowed.
**What to change:** Require TLS 1.2 as the minimum, TLS 1.3 where possible, ...
- `app.py:3`

### [HIGH] TLS-VERIFY-OFF (NIS2 Art. 21(2)(h) · GDPR Art. 32 · DORA Art. 9)
TLS certificate verification is disabled.
- `app.py:4`

### [MEDIUM] DORA-HTTP-NO-TIMEOUT (DORA Art. 9, 11)
Outbound HTTP call with no timeout: a slow provider can hang your service.
- `app.py:4`

### [MEDIUM] GDPR-PII-IN-LOGS (GDPR Art. 5(1)(f), 32)
A log or error-tracker call may include personal data ...
- `app.py:5`
```

Every report ends with what a scanner cannot check for the selected frameworks: for NIS2,
for example, management approval (Art. 20), tested backups, supplier assessment and the
24 h / 72 h / 1 month incident reporting flow (Art. 23).

## Good to know

- **Pattern-based.** Expect some false positives, and calls split over several lines can
  be missed. Review each finding in context.
- **Suppressing a finding.** Add `nis2-ignore` in a comment on the line and record why in
  your review.
- **Scanning a repo that contains the skill.** The scanner's source contains the patterns
  it looks for, so exclude it: `--exclude "nis2-guard/*"`.
- **Reports can be sensitive.** They never print secret values, but they do reveal file
  paths and weaknesses. Do not publish reports from private projects. The default report
  names are in `.gitignore`.

## Roadmap

- **Cyber Resilience Act** (Regulation (EU) 2024/2847): vulnerability handling and
  disclosure, security updates across the product lifecycle, SBOM.
- SARIF output for the GitHub Security tab.
- Pre-commit hook.
- Terraform and Kubernetes rules.
- Reports in Spanish and other languages.

## Contributing

Each rule is an entry in the `RULES` list of
[`nis2_scan.py`](./nis2-guard/scripts/nis2_scan.py) and needs a framework, the article it
relates to, a positive test and a negative test. Run the tests with:

```bash
python -m unittest discover -s nis2-guard/tests -v
```

Found a false positive or a missing check? Open an issue. Security problems in the tool
itself go through [`SECURITY.md`](./SECURITY.md).

## Disclaimer

nis2-guard helps align code with the technical measures of these frameworks. It does not
certify compliance and is not legal advice: NIS2, GDPR, the AI Act and DORA also require
governance, documentation, supplier management, training and incident-response
processes. Transposition and application dates vary by country and change over time.

## License

[MIT](./LICENSE). Created and maintained by
[Francisco Javier Aguayo Hernández](https://github.com/fjaguayo).
