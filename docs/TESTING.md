# Development and testing

## Build and test

Requires MSVC x64, CMake, the Windows SDK, Python 3.12 and Windows PowerShell 5.1.

```powershell
python -m pip install --only-binary=:all: --require-hashes -r scripts/analysis-requirements.txt
./scripts/Build-Native.ps1
python -m unittest discover -s tests -p 'test_*.py'
./tests/Test-NoNag.ps1
./tests/Test-WorkerExitCodes.ps1
./tests/Test-Upstream.ps1
./tests/Test-Package.ps1
```

To also test official files stored locally, set `NONAG_FIXTURE_ROOT` to a directory containing version-named folders, each with `ProcessLasso.exe` and `pl_rsrc_english.dll`. Keep these files outside the repository.

## Manual checks

Test the intended NoNag build on an installation where the original purchase reminder appears.

- Check Enable/Disable and GUI restart, migration from legacy patches and upgrades from previous DLLs.
- Cancel the UAC prompt or, if prompted, decline force-closing the GUI. Check that the files are preserved in both cases.
- Check normal launch, tray redisplay, startup launch, process-list updates, saved settings and feature-restriction messages.
- Check behavior after an official Process Lasso update.

Record the Process Lasso version, NoNag build and DLL hash. Update the README's manual check row after these checks.

## Create a release

1. When replacing a released DLL, add its hash to `src/known-files.json` so existing installations can be upgraded.
2. Run **Draft release** in GitHub Actions with the chosen tag.
3. Review the draft and ZIP, then publish the release.

To create a local development ZIP:

```powershell
./scripts/Build-Native.ps1
./scripts/Build-Release.ps1 -Tag development
```

For a release build, pass the same release tag to `Build-Native.ps1 -BuildId` and `Build-Release.ps1 -Tag`.

## Run compatibility checks

Run **Upstream compatibility check** in GitHub Actions.

- To check the published DLL and update the README, leave `development_build` off and `publish_results` on.
- To check the development DLL, turn `development_build` on. Its results are saved without README updates or Discord notifications.

Set the repository Actions variable `DLL_CHECKS_ENABLED` to `true` to enable daily checks at 09:17 JST. Store the Discord webhook URL in the Actions secret `DISCORD_WEBHOOK_URL`.

When a check requires analysis, download its report artifact and inspect the reported dialog calls or resources. Use `python scripts/check_compatibility.py --help` for local checks and reference registration. Register reviewed resource changes with `--record-reference --expected-source-hash <reviewed SHA-256>`. Text-operation summaries in `compatibility-reference.json` also require code review before updating.
