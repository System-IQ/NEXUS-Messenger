# Phase 0 — Project Foundation

## Goal
Installable APK that opens and shows splash screen.

## Gate (must all pass before Phase 1)

- [ ] GitHub Actions: CI workflow green
- [ ] GitHub Actions: Android Build produces `app-debug.apk`
- [ ] `android/` folder committed by CI
- [ ] APK installs on a real Android device
- [ ] App launches, shows "NEXUS" and "Private. Connected. Yours."
- [ ] No crash on start

## Known limitations

- **Flutter 3.47+ deprecates `package:flutter/material.dart`** in favor of
  `package:material_ui/material_ui.dart`. Migration is deferred until
  `material_ui` stabilizes as a separate package. Current code uses
  `// ignore_for_file: deprecated_member_use` with explanatory comments.

## Not in Phase 0
No identity, no network, no DB, no encryption, no navigation.
