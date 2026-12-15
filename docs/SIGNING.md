# Installer signing

v0.1 does not sign the desktop app.

- macOS: no Apple Developer ID, no notarization, no stapling. The GitHub Actions job builds an unsigned `.dmg` on `macos-14` (Apple silicon) and on `macos-13` (Intel). Gatekeeper will warn.
- Windows: no Authenticode certificate. The Windows job builds an unsigned NSIS installer. SmartScreen will warn.

CI does not receive a certificate secret. Adding one later belongs in the platform's signing service, not in this repository.

The Ubuntu test job does not build the webview shell. `cargo test --workspace --exclude canary-desktop` is the check that runs there.
