# Contributing to OpenASC-Catalogs

Thank you for your interest in contributing to the OpenASC project! 

OpenASC is an open-source repository of structured threat, control and asset catalogs. It provides a foundational resource for systematically identifying and mitigating security threats in the automotive domain utilizing classification models like STRIDE and MITRE ATT&CK©. OpenASC is designed to support processes outlined in Clause 15 of ISO/SAE 21434 and the United Nations regulation no.155 for cybersecurity management in road vehicles.

Your contributions help improve the quality and coverage of our catalogs.

## Quick Links
- [OpenASC-Catalogs GitHub Repository](https://github.com/steflokos/openasc-catalogs)
- [GitHub: Contributing to Projects](https://docs.github.com/en/get-started/quickstart/contributing-to-projects)
- [GitHub: About Pull Requests](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/proposing-changes-to-your-work-with-pull-requests/about-pull-requests)
- [GitHub: Creating a pull request from a fork](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/proposing-changes-to-your-work-with-pull-requests/creating-a-pull-request-from-a-fork)

## How to Contribute
1. **Fork the Repository**: Use the Fork button on our GitHub repository to create your own copy.
2. **Clone Your Fork**:
   ```sh
   git clone https://github.com/<your-username>/openasc-catalogs.git
   cd openasc-catalogs
   ```
3. **Create a Feature Branch**: Name your branch descriptively (e.g., `feature/add-new-threat-xyz`).
   ```sh
   git checkout -b feature/add-new-threat-xyz
   ```
4. **Add or Update Entries**: Make your changes directly to catalogs `catalogs/threats.json`, `catalogs/controls.json`, `catalogs/assets.json` depending on where you are contributing. Please ensure you are following [best practices](#best-practices) as explained below.
5. **Validate Your Changes**: Before submitting, validate your JSON files to ensure they conform to the schemas. You can use the built-in scripts, or the automatic schema validation of editors like VS Code. The schemas reject unknown fields, so a misspelled field name is an error.
   - Using built-in scripts:
     ```sh
     npm install
     npm run validate:threats
     npm run validate:controls
     npm run validate:assets
     npm run validate:all
     ```
   - The semantic lint checks what the schemas cannot (control bypass logic, threat reachability, `compromises` against `grants`, metadata against text). It reports findings and exits 0 unless you pass `--strict`:
     ```sh
     npm run lint:semantics
     node tools/lint/lint.mjs threats --limit all   # one catalog, every finding
     npm test                                       # what CI runs: validation, then the lint with --strict
     ```
     With `--strict` every `ERROR` and `WARN` finding fails. `INFO` findings never fail: they show facts and relations to look at, such as a control that applies in one domain only.
6. **Commit and Push**:
   ```sh
   git add catalogs/threats.json catalogs/controls.json catalogs/assets.json
   git commit -m "Add new threat or control or asset: XYZ description"
   git push origin feature/add-new-xyz
   ```
7. **Create a Pull Request**: Go to your fork on GitHub and click "Compare & pull request". Provide a meaningful title and description, and link to any related issues if applicable.
8. **Review Process**: The maintainers will review your PR. Please respond to any feedback or requested changes.
9. **Merge**: Once approved, your changes will be merged into the main repository.

## Branching Strategy

- Base your work on `main` and send your pull request to `main`.
- `main` always holds the latest release. CI validates the catalogs and runs the strict lint on every push and pull request.

## Best Practices
- **Atomic Commits**: Each pull request should address a single change (e.g., add or update one threat or control).
- **Descriptive Commit Messages**: Write clear, concise commit messages describing your change.
- **Document Complex Entries**: If your entry is complex, add documentation or comments.
- **Writing Controls**: A control that only notices an attack lists `detects`, not `denies`. Use `*` as the domain in `denies`, `detects` and `overriddenBy` unless the control's own text ties it to one domain, such as a cloud service for Backend. If it exists only in some domains (SecOC on the vehicle buses), name those in `denies` and `detects` and keep `*` in `overriddenBy`: each named entry counts only in the instance of its own domain. The lint (rule S2) lists the controls that name a domain, for information only. A control is bypassed by changing what it rests on: `Modify:Data` for rules and policy, `Modify:Crypto` for certificates and trust stores, `Elevate:Executable` for the code that enforces it. Hardware that cannot be changed (HSM, TPM, OTP, eFuses) denies `Modify:Crypto` and falls only to `Fault:Compute`. A bypass must never need something the control itself denies.
- **Writing Threats and Assets**: A threat whose name states a domain should not use `*` (S20), and an asset's name should match its domain; if a name lists two domains, make one asset for each (S19).
- **Check for Existing Issues/PRs**: Before submitting new ones, check if your idea or fix already exists.
- **Reference Issues**: In your PR description, reference issues your change addresses or closes (e.g., `Closes #123`).
- **Respectful Communication**: Keep discussions respectful and constructive.
- **Open Issues for Discussion**: If unsure, open a GitHub issue first to discuss your idea.

### Auto-ISAC ATM entries (T.07–T.20)

These follow the official Auto-ISAC Automotive Threat Matrix. Do not rename them, merge the copies of a technique that
ATM lists under several tactics, or add new entries to these families. Everything else may be improved: ratings and their
rationales, properties, `requires`, `grants`, `attackVector`, `metadata` and `unitedNationsRegulation155`. Keep a
description true to what ATM means by the technique. Copies of the same technique should carry the same `requires`,
`grants` and ratings unless the tactic really changes what the step needs or gives. New threats go into the STRIDE
families (T.01–T.06).

## Need Help?
If you have questions or need guidance, open an issue on GitHub or contact us via email at [mail@openasc.org](mailto:mail@openasc.org).

---
Thank you for helping us build a comprehensive and open TARA catalogs!
