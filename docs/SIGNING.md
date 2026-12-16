# Installer signing

v0.1 does not sign the desktop app.

- macOS: no Apple Developer ID, no notarization, no stapling. The GitHub Actions workflow asks for an unsigned `.dmg` on `macos-15` (Apple silicon) and on `macos-15-intel` (Intel). `macos-13` was retired on 2025-12-04, so the Intel job no longer uses that label. Gatekeeper will warn.
- Windows: no Authenticode certificate. The Windows job builds an unsigned NSIS installer. SmartScreen will warn.

CI does not receive a certificate secret. Adding one later belongs in the platform's signing service, not in this repository.

The Ubuntu test job does not build the webview shell. `cargo test --workspace --exclude canary-desktop` is the check that runs there.
