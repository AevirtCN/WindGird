# WindGird Plus 27H2

![Overview](docs/screenshots/app-overview.png)

WindGird Plus is a local malware scanning client for Windows. **PE feature extraction, ONNX model inference and deep inspection run entirely in the C# process** — no Python and no cloud sandbox are required. Scan history, quarantine, trust list and settings stay in `%LOCALAPPDATA%\WindGird` by default.

## Release notes — 27H2

- **Native file dialogs**: the sandbox, trust list, scan page and installer now use native Win32 `IFileOpenDialog` / `IFileSaveDialog` dialogs, fixing file selection in unpackaged WinUI 3 builds; sandbox and trust list also accept drag-and-drop.
- **Sandbox 2.0 review loop**: SHA-256 is shown after selecting a sample; completed runs can export a Markdown review report or add the sample to trusted files with confirmation; large samples are statically inspected with a 64 MB prefix cap to avoid excessive memory use.
- **Trust list 2.0**: select or drop multiple files at once and trust them in a batch, with duplicates/missing paths skipped; trust matching is SHA-256 only so replacing a file at the same path cannot bypass it.
- **OTA source diagnostics**: update checks always report the effective source(s) (for example `GitHub` or `Gitee + GitHub`) and explain fallback when one source fails, so the source field is never empty.
- **27H2 versioning**: main app, installer, boot loader, WPF host and UI all report `27H2`; older 1.5.x clients treat `v27H2` as a newer version.

- **Download preflight 2.0**: completed downloads in the Downloads folder are scanned automatically; malicious files are quarantined and blocked, suspicious files show a "review before opening" prompt with one-click Send to Sandbox, and clean files show a passed-precheck notice; locked files are retried automatically.
- **OneSync live blocking 2.0**: sandbox monitors rapid mass file rewrites (ransomware-like), Canary decoy tampering, Run/RunOnce persistence writes, suspicious child processes and high-risk outbound ports; a hit immediately blocks the run and terminates the whole process tree, with a "live blocked" badge.
- **Sandbox replay and shareable report**: behavior timeline adds Replay and category filters (process/command, filesystem, registry, network); exports a standalone offline HTML review report with verdict, score ring, stats, evidence, timeline, IOC summary and print styling.
- **Sandbox shortcuts and quarantine**: Explorer context menu adds "Open with WindGird Sandbox", the tray adds "Open file in sandbox…", `--sandbox` CLI argument is supported, and the sandbox page adds "Pick from recent downloads" plus one-click sample quarantine.
- **Page transition animations**: main navigation switches with direction-aware slide transitions.
- **Availtr V3.3 and V3.3-Speedy**: two new local detection models, with old V3.2 model choices migrated to the V3.3 default and threshold calibrated on 3,454 clean system PEs.
- **Strong popup ad blocking**: closes ad popups using Chinese/English ad keywords, ad process names, popup heuristics and CTA scoring, paired with Edge extension 1.2.0 ad-domain blocking.
- **MindUp machine learning**: five learning-strength levels (default 4), continuously tuning thresholds and ad features from scan, false-positive, confirmed-malicious and popup-block feedback.

## Release notes — V1.5.2 Beta

- **Faster scans**: the signature prefilter no longer hashes every unsigned third-party file or queries the system catalog for non-system paths; trusted signature results are cached locally so repeat scans skip re-verification; signature prefilter concurrency rises from 2 to 4–12 workers and Balanced/Fast model worker counts are higher.
- **OTA downloader**: built-in 16-connection, 64-segment parallel downloader with infinite 1-second retries and resume. Gitee stays the default; a one-shot "Switch to GitHub (this once)" button is added to Settings. Gitee's attachment CDN currently ignores Range requests, so that channel automatically falls back to a single connection with infinite retry.
- **Faster OTA install with live progress**: the setup CLI writes stage and percentage to a progress file; the Boot progress window is shown again for OTA updates; update installs copy files with up to 4 parallel workers and skip unchanged files by length + timestamp instead of hashing every file; payload extraction polls directory size less often.

## V1.5.1 Beta (glass fix)

- Fixes the white opaque window when Frost Intensity is 0%: the system Acrylic backdrop is now always attached and only made nearly transparent, so desktop blur remains visible at every frost level.
- Toggling "Global Liquid Glass" in Settings now attaches or releases the backdrop immediately without restarting.
- Version unified at `1.5.1 Beta`; OneSync features are unchanged from 1.5.0.

## V1.5.0 Beta — OneSync features

- Visual OneSync Sandbox page with live verdict, score, behavior timeline and family; CLI adds `sandbox <file> --timeout N` with JSON output and exit codes 0/3/4.
- Pre-download and web protection: URL heuristic rules run before prefetch and on Edge main-frame navigation; malicious pages are replaced with a local block page.
- Automatic Edge extension install: signed CRX3 package plus per-user/policy registry entries; manual load remains as fallback.
- Silent virus-family classifier (ransomware, worm, downloader, dropper, backdoor, miner, stealer, adware, rootkit) as extra evidence without changing verdicts.
- Private OneSync virtual VRAM pool (off by default): when dedicated VRAM reaches 85%, up to 256 MB of idle RAM mirrors WindGird model segments; no fake VRAM reporting or driver modification.
- Protection recording (off by default): 2 fps in-memory 10-second ring for full screen + foreground app; saves MJPEG AVI on risky actions with a non-removable watermark and live action overlay/timeline.
- Version unified at `1.5.0 Beta` (superseded by `1.5.2 Beta`).

## Previous release — V1.3.8

V1.3.8 keeps the scan state when navigating away and back by sharing a single scan view model, so progress, findings and logs continue seamlessly. Fluid Cloud corners now use DWM anti-aliased rounding on Windows 11 instead of a hard GDI region. Default window background opacity is 75%. The Appearance page adds five live sliders: background opacity (0–100%), frost intensity (0–100%), glass opacity (0–100%), glass corner radius (0–32 px) and other corner radius for Fluid Cloud, notifications and buttons (0–32 px). Version numbers are unified at `1.3.8`.

## Previous release — V1.3.7

V1.3.7 fixes the installer hanging in "Not Responding" during a fresh install. Configuration backup, uninstall and user-data cleanup now run on a background thread so the UI thread stays responsive and progress keeps updating. The configuration backup also skips `RollbackVault` (the real-time protection baseline mirror, which can hold tens of thousands of files and several GB) and restore preserves the existing local vault; a fresh install still removes the old vault during cleanup. Version numbers are unified at `1.3.7`.

## Previous release — V1.3.6

V1.3.6 fixes three UI issues found in 1.3.5: Fluid Cloud text is now visible immediately when the bar expands (the previous opacity animation left it invisible); scan completion, cancellation and error paths now all enter a guaranteed collapse countdown and slide off-screen instead of staying open; and a single notification no longer draws the extra outer shelf background, so the card fits its own window without a double-layer look. Multi-category stacks still keep the outer grouped glass shelf. Version numbers are unified at `1.3.6`.

## Highlights

- **Detection models**: six Availtr models bundled — `Availtr V3.2-Speedy` by default, plus `V3.2-Max`, `V3.2-Turbo`, `M1`, `V3.2-Ultra` and `V3.2` (all at threshold 0.90, auto-applied when switching models); 1,537-dimensional PE features and ONNX Runtime 1.20.1 CPU inference.
- **Scan modes**: Smart, Full, Custom and Explorer right-click scan.
- **Detection evidence and false-positive feedback**: selecting a finding shows model score/threshold, entropy, suspicious APIs, signer status, overlay/embedded PE details, macro/PDF active content and sandbox results; suspicious or malicious items can export a local JSON feedback report without uploading anything.
- **Incremental scan cache**: unchanged clean files are skipped when path, size, mtime, model, threshold and scan policy all match; only clean verdicts are cached, archive contents are re-analyzed, and the setting can be disabled in Settings.
- **Deep inspection**: embedded 7-Zip extraction, image / PDF / Office overlay data and embedded PE, macro and PDF active content, entropy checks and sandbox behavior review.
- **Publisher signature trust**: only Microsoft-signed files and files signed by this project's pinned certificate are trusted; everything else still goes through model scoring.
- **Quarantine**: AES-256-GCM encrypted storage with DPAPI master key and restore / permanent delete guarded by a secure-desktop challenge.
- **Real-time protection**: user-level directory monitoring for Desktop, Downloads, Documents, Temp and Startup folders; hits are moved to quarantine immediately.
- **History and audit**: local scan history, CSV export and hash-chained audit log.
- **WinUI 3 + WPF hybrid UI**: the main shell is WinUI 3; the bottom-right alerts and OOBE are rendered by a bundled WPF host with a clean light theme. The OOBE transitions into the overview with a keyframed expand animation.
- **OOBE presets and auto-start**: Balanced / Max Protection / Lite presets and optional launch at sign-in.
- **System security check-up**: one-click score card on the overview page.
- **Optional sample sharing**: after explicit consent and browser OAuth (GitHub / Gitee), the client forks the fixed sample repository `AevirtCN/WindGird-Features`, creates a branch, commits the sample and opens a Pull Request.
- **Browser download pre-check**: reads Edge / Chrome / Brave / Firefox download links, pre-fetches up to 64 threads into the sandbox, blocks malicious links and cancels the browser download, then shows a WPF alert.
- **Hardened sandbox**: low-integrity restricted token + Job Object; token or job failures fail closed.
- **Installer progress and ETA**: extraction progress is based on real bytes written to the temp directory and refreshed every 150 ms with remaining-time estimates; file copying reports file/byte progress in real time and stays cancellable mid-file.
- **Installer and uninstaller**: single-file setup installs the root certificate, shortcuts, context-menu entry and uninstall entry; when an existing installation is detected it offers update install (only changed files), fresh install (removes old program and user data, with an optional compressed `.bin` config backup), and restore-my-config from a `.bin` backup; uninstall can keep or remove local user data.
- **File transaction guard (V1.3.2)**: mirrors Documents / Desktop / Pictures into a per-boot rollback vault; burst edits (100+ files in 1s) with entropy/header/extension encryption signals freeze originals and ask for rollback through the secure-desktop gate; declining keeps backups until next reboot. Mass deletion (100+ files in 1s) is automatically restored from baseline with a danger toast and audit log.
- **Developer edition boot & GPT guard (V1.3.2)**: `WindGirdBoot.efi` chains to `bootmgfw.efi` with SHA-256 verification and pre-OS GPT validation/quarantine/rebuild; the kernel driver adds a 5-second GPT watchdog that restores the in-memory baseline on corruption.
- **OTA updates**: default policy is auto download + verified silent install, re-checked every 5 minutes after the initial startup check; prompt-only auto download or disabling automatic updates is available in Settings → About.

## Screenshots

![OOBE welcome](docs/screenshots/oobe-welcome.png)

![OOBE protection](docs/screenshots/oobe-protection.png)

![OOBE appearance](docs/screenshots/oobe-appearance.png)

![Blocked download alert](docs/screenshots/toast-guard.png)

![Scan](docs/screenshots/app-scan.png)

![Quarantine](docs/screenshots/app-quarantine.png)

![Settings](docs/screenshots/app-settings.png)

## Model repository

Model weights and checkpoints are stored separately:

- Gitee: <https://gitee.com/aevirtcn/windgird-model>
- GitHub mirror: <https://github.com/AevirtCN/windgird-model>

(Sample sharing lives in a separate repository: <https://github.com/AevirtCN/WindGird-Features>.)

Place `availtr_v3.2_speedy.onnx`, `availtr_v3.2_max.onnx`, `availtr_v3.2_turbo.onnx`, `availtr_m1.onnx`, `availtr_v3.2_ultra.onnx` and `availtr_v3.2.onnx` under `training/checkpoints/` before building from source.

## Build

Requirements: Windows 10/11 x64, .NET 8 SDK, Visual Studio 2022 with Windows App SDK and C++ desktop workloads.

```powershell
# Main app
dotnet build WindGird.UI.csproj -c Release -p:Platform=x64

# Publish main app
dotnet publish WindGird.UI.csproj -c Release -r win-x64 --self-contained true `
  -p:WindowsAppSDKSelfContained=true -p:PublishReadyToRun=false -p:Platform=x64 -o dist\payload-app

# Scan regression (including signature-trust assertions)
dotnet run --project tools\scan-harness\ScanHarness.csproj -c Release
```

The single-file installer is assembled with `tools/build-merged.ps1` and `tools/make-single.ps1`.

## Notes

- Scan results are model inferences and not a guarantee of absolute safety.
- Sample upload is off by default and only runs after explicit consent and account binding.
- See [LICENSE](LICENSE) for the project license.