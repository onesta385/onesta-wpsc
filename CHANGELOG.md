# Changelog

## 0.1.0-rc.5 (unreleased)

- Canonicalize the system temporary directory before locking, including Windows short directory names.
- Report and resolve executable uploads before approving the first baseline. Explicit acceptance is required.
- Detect extra distribution files and allow the operator to display their relative paths locally.
- Avoid initializing state when looking up an ID in an unused directory.

## Earlier candidate changes

- Added the upstream WP SAFE file and uploads scanners, resumable private SQLite state, explicit baseline approval, and offline WordPress release-checksum comparison.
- Added offline checks for three WordPress settings, user-supplied version intervals and SHA-256 fingerprints.
- Added a WP-CLI inventory adapter and fictional inputs with regression tests.
