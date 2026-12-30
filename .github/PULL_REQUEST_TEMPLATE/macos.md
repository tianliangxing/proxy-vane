<!--
Thank you for contributing to ProxyVane! Please read CONTRIBUTING.md first.

Quick reminders:
  - This pull request must target the `master` branch.
  - Comment on the linked issue BEFORE you start and wait for a maintainer reply.
  - Fill in each part below. The automated PR Check verifies required fields.
  - macOS template. Other platforms: ?template=windows.md or ?template=linux.md.
-->

## Linked issue
Fixes #
<!-- type the issue number right after the #, for example: Fixes #123 -->

## What does this pull request do?
<!-- What changed and why, in a few sentences. -->

## macOS signing and testing
<!-- macOS changes are accepted only if YOU built, signed and ran the app. See CONTRIBUTING.md. -->
- **macOS version and chip:** <!-- e.g. macOS 15.4, Apple M4 -->
- **Xcode version:** <!-- e.g. 16.3 -->
- **How you signed the app:** <!-- e.g. Developer ID with my own team and local bundle IDs -->
- **Did the signed app run and behave correctly with your change?** <!-- what you saw, and was the system extension approved? -->

## Tests
<!-- Write each answer after the question. CI runs on top of this, but we also need to know what YOU ran locally. -->
- **Did you run the tests locally? (which ones, on which system):** <!-- MacOS/tests/logic/run.sh and MacOS/tests/pbtest.py (suites run) -->
- **Result or output (paste the last lines):** <!-- e.g. "all passed" -->
- **Did anything fail? (what, and why):** <!-- "no", or what failed and why -->
- **New tests added (or "none"):** <!-- files or test names -->
- **Tests removed or changed (or "none"):** <!-- and why -->

## Anything else? (optional)
<!-- New dependencies, screenshots, logs, or notes for reviewers. -->

---
By opening this pull request I confirm that it targets `master`, that I commented on the linked issue before starting, and that I ran the tests listed above.
