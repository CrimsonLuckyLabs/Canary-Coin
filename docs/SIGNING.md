# Installer signing

Desktop installers and CLI binaries are unsigned unless the matching GitHub Actions secrets are set. `.github/workflows/installers.yml` signs automatically when those secrets exist, and still produces working unsigned artifacts when they do not.

## macOS

Set:

- `APPLE_CERTIFICATE` — base64 Developer ID Application certificate
- `APPLE_CERTIFICATE_PASSWORD`
- `APPLE_SIGNING_IDENTITY`
- `APPLE_ID`
- `APPLE_PASSWORD` — app-specific password
- `APPLE_TEAM_ID`

Tauri uses those values to sign and notarize the `.dmg`. The workflow also `codesign`s the standalone `canary` CLI when `APPLE_SIGNING_IDENTITY` is present.

Without the secrets, Gatekeeper warns on first launch.

## Windows

Set:

- `WINDOWS_CERTIFICATE` — base64 Authenticode `.pfx`
- `WINDOWS_CERTIFICATE_PASSWORD`

The workflow signs the NSIS installer and `canary.exe` with `signtool`. Without the secrets, SmartScreen warns.

## Tests

The Ubuntu test job does not build the webview shell. `cargo test --workspace --exclude canary-desktop` is the check that runs there.
