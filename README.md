# Bossware Detector (Transparência Scan)

**Am I being monitored on my work computer?** A free, open-source tool that looks, only on your own computer and in read-only mode, for activity-monitoring software, security tools (antivirus/EDR) and device-management tools (MDM).

- Sends no data to the internet (no telemetry).
- Changes nothing and does not need administrator rights.
- Explains each finding in plain language and generates a request for information to the employer (Portuguese Labour Code, art. 20; GDPR).

*Português: see [README.pt.md](README.pt.md).*

## Status and limits
- The PowerShell script has been tested on one real Windows computer (no false positives). The GUI program and the macOS modules have not yet been validated on real machines.
- Detection is by name only. It is a clue, not proof. A clean result does not guarantee that no monitoring exists (server-side logs, VPN, proxy and email are not visible), and false positives and negatives are possible.
- Your organisation's security tools may log that you ran the script. Run it only if your organisation's policy allows it.
- This is information, not legal advice. Complaints in Portugal: CNPD (personal data) or ACT (working conditions).

## Nothing to install
**PowerShell:** open PowerShell (no administrator needed), paste the contents of `transparencia.ps1` and press Enter. It shows, colour-coded, what looks like activity monitoring (red), security software (yellow) or device management (cyan). If your employer blocks PowerShell, do not bypass the block. An English version is in `transparencia.en.ps1`.

**Browser:** open `checker.html` (English) or `verificador.html` (Portuguese), paste the names you see in Task Manager, and get an explanation plus a request for information to your employer. Read also `docs/guide_workers_en.pdf` (English) or `docs/guia_trabalhadores.pdf` (Portuguese).

## For people who do not code (Windows program)
1. Go to **Releases** (or the *Actions* tab, artefact `TransparenciaScan-windows`) and download `TransparenciaScan.exe` and `SHA256.txt`.
2. Check the checksum: `Get-FileHash TransparenciaScan.exe` must match `SHA256.txt`.
3. Double-click it. Windows may warn that the program is unsigned: *More info > Run anyway*.
4. Tick the confirmation box and click **Verificar este computador** (Scan this computer).

Alternative with Python installed: download the project and double-click `Iniciar.bat`.

## Before using it on a work device
Run it only if internal policy allows it; if in doubt, ask the IT team. Do not bypass restrictions. Security and management software is usually legitimate. What the law requires is a legitimate purpose, proportionality and transparency, and that monitoring is not used to control job performance.

## Optional signature updates
In the window, tick "Check for a newer list first", or run `python -m transparencia atualizar`. It only downloads: it does not send your version, name or system. The list is accepted only with a valid digital signature and a higher serial number. The program code is never updated. Maintainers: see `tools/` and `docs/AUTOMACAO.md`.

## Experimental features (Windows)
- **Camera and microphone in use right now:** read from the Windows registry (read-only). Normal during video calls.
- **Digital signature:** shows who signs each relevant program; programs without a valid signature score points.

Neither has been tested on real equipment yet; help validating them is welcome.

## Command line
`python -m transparencia triage|baseline|scan [--saida report.html]`

## Contributing
Add names and domains to `transparencia/assinaturas.json` (see CONTRIBUTING.md). MIT licence.
