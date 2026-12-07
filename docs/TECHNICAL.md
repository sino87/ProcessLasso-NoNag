# Technical details

## How the DLL works

Process Lasso loads `version.dll` from its installation folder. NoNag uses this DLL to intercept `DialogBoxParamW`, the Windows function that opens dialog windows. It checks the dialog resource and parameters to identify purchase and discount reminders before they appear.

Windows VERSION functions are forwarded to the original DLL in System32. Feature restrictions and activation continue to use Process Lasso's own behavior. Matching reminders opened with `/nag` are also suppressed.

The dialog filter is implemented in [dialog_hook.cpp](../native/dialog_hook.cpp).

## Installation and backups

The CLI accepts a Bitsum-signed x64 EXE or a recognized legacy patch with its matching backup. It verifies the supplied DLL against its manifest. Future signed EXEs can be accepted without adding their hashes to a version list.

Migration from v0.1.1 and earlier requires the matching `ProcessLasso-Original.exe`. If an official update leaves a backup from a known older version, the CLI removes that backup and keeps the updated EXE. Unknown DLLs and unknown or newer backups block the operation.

If the GUI is running, the CLI closes and restarts it when replacing files. The core engine continues running. If a file operation fails, the CLI attempts to restore the previous files. If recovery is incomplete, it reports a temporary directory to keep for recovery and skips automatic restart.

File handling is implemented in [NoNag.psm1](../src/NoNag.psm1).

## Automated compatibility checks

GitHub Actions downloads the official Process Lasso installer and the latest published NoNag DLL. After checking signatures and checksums, it verifies:

- The EXE can load the DLL and install the dialog hook.
- Reminder dialogs use the identifiers, parameters and resource content that NoNag expects.
- The DLL suppresses reminders, preserves other dialogs and forwards Windows VERSION functions correctly in the test program.

Changes to drawing code, register allocation or temporary stack positions can pass when the reminder conditions still hold.

| Result | Meaning |
|---|---|
| `pass` | The automated checks succeeded. |
| `review` | A change needs analysis, or a compatibility test did not succeed. |
| `error` | A download, signature check or check tool failed. |

A published-DLL check that passes updates the README's automated check row. Normal launch, tray redisplay and startup behavior are checked manually and recorded in the manual check row.

See [Development and testing](TESTING.md) for build, test and release steps.
