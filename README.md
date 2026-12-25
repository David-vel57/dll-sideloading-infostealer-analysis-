# Static Malware Analysis: Infostealer Campaign via DLL Side-Loading

![Platform](https://shields.io)
![Analysis](https://shields.io)
![Lab](https://shields.io)

## Executive Summary

This repository documents a static malware analysis of a trojanized software installer campaign distributed in the wild. The threat actors distribute nested, password-protected archives masquerading as legitimate third-party software installers via malvertising and spoofed file-hosting domains.

Inside the final payload, the attackers leverage **DLL Side-Loading** (MITRE ATT&CK **T1574.002**) by pairing a legitimate, digitally signed Chromium/Google Chrome installer (`Setup.exe`) with a custom Windows Side-by-Side (SxS) assembly manifest (`156.0.8078.48.manifest`) and a maliciously crafted `chrome_elf.dll` loader. When executed, the loader decrypts an in-memory **Infostealer** (`Trojan-PSW.Win64.Warden` / *Shellcode Runner*) designed to harvest browser session cookies, saved credentials, and active account tokens.

> **Disclaimer:** For security and compliance reasons, no malicious binaries (`.exe`, `.dll`, or `.zip`) are hosted in this repository. Only technical documentation, sanitized screenshots, and Indicators of Compromise (IoCs) are provided for educational and defensive research purposes.

---

## 1. Delivery Mechanism & Evasion Layers

The payload employs a multi-stage archive structure designed to bypass automated cloud sandboxes, browser download filters, and user suspicion:

1. **Malvertising & Spoofed CDN:** Users are redirected to a disposable phishing domain (`hxxps://meganz-light-cdn.g3h8sf2hlds3ne[.]website/`) serving `SETUP_PACKAGE_(KEY=3629).zip`.
2. **Nested Archives & Visual Password Obfuscation:**
   * **Stage 1 (`SETUP_PACKAGE_(KEY=3629).zip`):** Contains an image (`PASS KEY.png`) displaying the password for the second archive, preventing automated AV scanners from unpacking the payload without OCR.
   * **Stage 2 (`UNL0CK_SETUP.zip`):** Uses homoglyph substitution (`0` instead of `O`) and weighs only `2.7 MB`—an immediate anomaly compared to genuine standalone software packages.
   * **Stage 3 (`SETUP.zip`):** Unpacks the three final components into a single directory.

---

## 2. Isolated Lab Environment

To prevent accidental execution or network exposure during inspection, all static analysis was performed inside an isolated environment:

* **Host OS:** Windows 10/11
* **Guest VM:** Arch Linux (`x86_64`) running on Oracle VirtualBox
* **Containment Controls:**
  * Clean VM snapshot created prior to sample retrieval.
  * Virtual network adapter disconnected immediately after downloading the archive inside the guest OS (100% air-gapped during extraction and analysis).
  * Shared clipboard, drag-and-drop, and shared folders disabled.

---

## 3. Static Analysis Findings

### 3.1 Side-by-Side Assembly Hijacking (`.manifest`)

Inspecting the directory contents and XML manifest reveals how the attacker forces the legitimate executable to load the rogue library:

```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
  
  <file name='chrome_elf.dll'/>
</assembly>
```

* `Setup.exe` (`4.52 MB`) is a genuine Chromium/Chrome installer compiled to look for the private assembly `156.0.8078.48`.
* By placing this forged `.manifest` alongside `Setup.exe`, the Windows Loader prioritizes the local `chrome_elf.dll` (`770 KB`) over system directories, inheriting the parent process's digital signature trust and UAC elevation.

![Manifest and Directory Structure](images/01-manifest-xml.png)

---

### 3.2 PE Header Inspection & Cryptographic Hashes

Using `file` and `sha256sum`, both binaries were verified as native 64-bit Windows Portable Executables (`PE32+`):

* `Setup.exe`: `PE32+ executable for MS Windows 10.00 (GUI), x86-64, 11 sections`
* `chrome_elf.dll`: `PE32+ executable for MS Windows 6.00 (DLL), x86-64, 6 sections`

![PE Headers and SHA-256 Hashes](images/02-pe-headers-hashes.png)

---

### 3.3 Import/Export Address Table Analysis (`objdump`)

Inspecting the PE tables of `chrome_elf.dll` exposes its dual nature as a proxy stub and in-memory shellcode loader:

* **DLL Proxying (Export Table):** Exports genuine Chrome functions (`IsBrowserProcess`, `SignalChromeElf`) to prevent `Setup.exe` from crashing upon initialization, while its internal module name reveals its true origin (`loader.dll`).
* **Minimal Static Imports (IAT):** Imports only `user32.dll`, `kernel32.dll`, and `api-ms-win-core-synch-l1-2-0.dll`, deliberately omitting network (`winhttp.dll`, `ws2_32.dll`) and cryptography (`crypt32.dll`) libraries from the static import table.
* **Memory Manipulation & File Enumeration:** Calls `VirtualProtect` to allocate `RWX` (Read-Write-Execute) memory regions for decrypting shellcode at runtime, alongside `CreateFileW` and `FindFirstFileExW` for filesystem enumeration.

![Import Address Table and VirtualProtect](images/03-iat-imports.png)

---

## 4. Threat Intelligence & Post-Execution Behavior

Querying the SHA-256 hash of `chrome_elf.dll` on VirusTotal corroborates the static analysis findings:

* **Detections:** Flagged by 21/65 security vendors (e.g., `Trojan-PSW.Win64.Warden.gen`).
* **Behavioral Tags:** `infostealer`, `shellcoderunner`, `obfuscated`, and `detect-debug-environment` (anti-VM/anti-debugging checks).
* **Observed Impact:** Once decrypted in memory, the stealer accesses Chromium-based browser profile directories (`User Data\Default\Network\Cookies` and `Login Data`), leverages the Windows DPAPI (`CryptUnprotectData`) under the active user context to extract session cookies, and exfiltrates the logs to automated attacker infrastructure for immediate session hijacking.

![VirusTotal Threat Intelligence Report](images/04-virustotal-report.png)

---

## 5. Indicators of Compromise (IoCs)

| Artifact | Type | SHA-256 Hash | Notes |
| :--- | :--- | :--- | :--- |
| `chrome_elf.dll` | Malicious Loader (`PE32+`) | `4f720e94b592fc8a3c7373e6ff7a4d49f4412b2ce473d9b20f0abc02c492393b` | Internal name: `loader.dll` |
| `Setup.exe` | Decoy Binary (`PE32+`) | `480f275b63d1ea39113cbc8344ac395578acc25b432bd39af5fbc77005179aca` | Legitimate Chromium installer |
| `156.0.8078.48.manifest` | SxS Assembly XML | `1e02a4dfe815d293d35e2317146f4d825c4ae48d634b32ca8e6ffbb824a9a409` | Triggers DLL Side-Loading |
| `meganz-light-cdn.g3h8sf2hlds3ne[.]website` | Distribution Domain | — | Spoofed cloud storage page |

---

## 6. Remediation & Defensive Takeaways

* **Session Invalidation:** Password changes alone do not revoke stolen session cookies and active browser tokens; active sessions must be explicitly terminated server-side.
* **Host Containment:** Run offline antimalware scans (Microsoft Defender Offline / Malwarebytes), audit browser extensions, and reset credentials from a clean device.
* **Application Hardening:** Enable browser App-Bound Encryption, enforce hardware-backed 2FA (FIDO2/Passkeys), and avoid running unsigned or unverified third-party installers.
