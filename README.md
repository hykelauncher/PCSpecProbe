# PCSpecProbe

> **Don't get scammed buying a second-hand PC. PCSpecProbe probes the real hardware and catches fake specs in under 60 seconds.**

**Supported:** Windows 8.1 / 10 / 11 (64-bit) — Full features  
**Partial support:** Windows 8 / 7 (64-bit) — Core checks work, some features limited  
**Not supported:** 32-bit Windows, Windows XP / Vista

**Developer:** Hykelauncher  
**Platform:** Windows 7 / 10 / 11  
**No installation required on the PC you are checking**

---

## The Problem

Buying a second-hand or refurbished PC has always been a gamble.

Sellers discovered that Windows displays hardware information from the **registry** — and the registry can be edited by anyone. A machine with a slow Intel Core i3 processor can be made to display "Intel Core i7" in System Properties, Device Manager, and even third-party tools that read from the same registry key. The RAM size, CPU name, and other details shown to the buyer are simply text entries that a seller can change in under 30 seconds using `regedit`.

This exact scenario happened to the developer of this project. A PC was purchased that claimed to be a high-performance machine. It was painfully slow. Later it was discovered the CPU label had been changed in the registry — the machine was a fraction of what was advertised.

Beyond registry edits, sellers also:
- Sell machines with **degraded batteries** as "barely used"
- Install **cracked or pirated Windows** copies
- Advertise **USB 3.0** when ports are only USB 2.0
- Pass off **heavily used drives** as new (drives track their own power-on hours internally)
- Use **display units** that have been running for months without a restart

None of these tricks are visible from a quick look at System Properties.

---

## The Solution

**PCSpecProbe** reads hardware from **multiple independent sources** and cross-checks them against each other. If a seller has changed the CPU label in the registry, the tool catches it because the SMBIOS firmware (burned into the motherboard at the factory) tells a different story.

It ships as a **standalone `.exe` file** — no Python, no installation, no internet connection needed on the PC being checked. Copy it to a USB stick, plug in, double-click, done.

---

## Quick Start (Recommended — EXE version)

> **No Python needed on the PC you are checking.**

1. Copy `PCSpecProbe.exe` to a USB stick
2. Plug the USB stick into the PC you want to inspect
3. Double-click `PCSpecProbe.exe`
4. Wait ~60 seconds for all checks to complete
5. Read the verdict — a full report is saved automatically next to the exe

**Run as Administrator for best results:**  
Right-click `PCSpecProbe.exe` → **Run as administrator**  
This unlocks full SMART disk data and ensures the Windows activation check reads correctly.

---

## What It Checks

### Fraud Detection

| Check | What It Catches |
|---|---|
| **CPU name cross-check** | Compares the registry label (editable by anyone) against SMBIOS firmware (factory-burned into the motherboard). A mismatch means the CPU name was tampered with. |
| **Core count validation** | Verifies the number of physical cores matches what is expected for the claimed CPU tier. A fake "i7" running on an i3 chip will have too few cores. |
| **L3 cache validation** | Cache size is dictated by the physical chip and cannot be faked. An i3 chip claiming to be an i7 will have far less cache than expected. |
| **RAM size cross-check** | Reads physical memory sticks from SMBIOS and compares the total to what Windows reports. A mismatch means the OS is being shown a false number. |
| **Windows activation** | Uses Microsoft's own Software Protection Platform to check if Windows is genuinely licensed or cracked/pirated. |
| **Virtual machine detection** | Detects if the machine is actually a virtual machine, in which case all hardware specs are virtualised and meaningless. |
| **CPU benchmark** | Runs a timed compute test and compares the result to expected performance for the claimed CPU tier. A chip far too slow for its claimed tier raises a flag. |

### Hidden Usage History

| Check | What It Reveals |
|---|---|
| **SMART disk health** | Reads the drive's internal power-on hour counter, error counts, and SSD wear level. A seller cannot fake this — it is stored inside the drive's own firmware. A "new" SSD with 15,000 power-on hours has been running for over a year continuously. |
| **Battery health** | Reads the battery chip's design capacity vs its current maximum capacity. A battery at 60% health means the machine has been heavily used regardless of what the seller claims. |
| **System uptime** | Checks how long the PC has been running without a restart. A machine with 60+ days of uptime was never shut down — a strong sign it was a display or demo unit. |
| **Blue screen (BSOD) crash history** | Reads the Windows event log for blue-screen crashes in the last 90 days, names each crash code and its likely cause (RAM, disk, GPU, driver), and counts sudden power-offs. Also warns if the event log was cleared or is suspiciously short — a common way to hide crash history. |

### General Verification

| Check | What It Shows |
|---|---|
| **RAM stick detail** | Manufacturer, part number, type (DDR4/DDR5), speed, and slot location for every physical memory module. |
| **Display info** | Real monitor model, screen resolution, and actual refresh rate. Useful for verifying "144Hz gaming monitor" claims. |
| **Network adapters** | Real NIC model, MAC address, link speed, and WiFi generation (WiFi 4 / 5 / 6 automatically detected). |
| **USB controllers** | Confirms whether USB 3.x controllers are actually present — blue-coloured ports do not always mean USB 3.0. |
| **GPU** | Full graphics card name, VRAM, driver version, and hardware ID. |
| **Motherboard & BIOS** | Manufacturer, model, BIOS version, and serial number. A generic OEM serial is flagged. |
| **CPU temperature** | Reads thermal zone temperatures at idle. A CPU already running hot means poor cooling or thermal throttling. |

---

## How It Works

```
Registry (editable by anyone)
        ↓
    COMPARED AGAINST
        ↓
SMBIOS / WMI (read from hardware firmware)
        ↓
    COMPARED AGAINST
        ↓
Physical hardware counts (cores, cache, RAM sticks)
        ↓
    VALIDATED AGAINST
        ↓
Performance benchmark + SMART counters + Battery chip
        ↓
    FINAL VERDICT
```

At the end, the tool prints a clear verdict:

- **ALL SPECS APPEAR LEGITIMATE** — no discrepancies found
- **SUSPICIOUS ISSUE(S) DETECTED** — lists every problem found with a recommendation not to purchase

A full plain-text report is saved automatically so you can keep a record or share it with someone else.

---

## Building the EXE Yourself

The `PCSpecProbe.exe` is built from `check_pc.py` using PyInstaller.  
You only need to do this **once on your own machine** to produce the exe.

**Requirements to build:**
- Python 3.8+ installed on **your** machine (not the PC being checked)
- Internet connection (to download PyInstaller during the build)

**Steps:**
1. Double-click `build.bat`
2. Wait ~60 seconds
3. `PCSpecProbe.exe` appears in the same folder
4. Copy it to your USB stick — that is the only file you need going forward

The build script automatically creates an isolated environment, installs PyInstaller inside it, builds the exe, and cleans up all temporary files. Your global Python installation is not modified.

---

## Files

```
PCSpecProbe/
├── PCSpecProbe.exe         — standalone executable (copy this to your USB stick)
├── build.bat             — builds the exe from source (run once on your machine)
├── check_pc.py           — source code
├── run.bat               — runs the Python script directly (requires Python)
├── README.md             — this file
└── PCSpecProbe_report_*.txt     — reports saved automatically after each run
```

**For everyday use — only `PCSpecProbe.exe` is needed.**  
Everything else is for development and rebuilding.

---

## Antivirus Warning

Some antivirus programs flag PyInstaller-generated executables as suspicious.  
This is a **false positive** — PyInstaller bundles the Python runtime into a single file, which looks similar to how some malware packages itself.

If your antivirus blocks it:
- Add `PCSpecProbe.exe` to your antivirus whitelist / exclusions
- Or run `check_pc.py` directly using Python and `run.bat` instead

The full source code is in `check_pc.py` and can be read and verified by anyone.

---

## Upcoming Features

These features are planned for a future update. The goal is to make PCSpecProbe even harder to fool and more useful for anyone checking a PC before purchase.

### Tier 1 — High impact, directly catches fraud

| Feature | Why it is planned |
|---|---|
| **KMS / crack tool detection** | Windows can show "Genuine" via a KMS emulator hack. Scanning installed programs and startup entries for known piracy tools (KMSPico, KMSAuto, Windows Loader, etc.) will catch this case. |
| **CPU throttle stress test** | Runs the benchmark 3 times back-to-back. If performance drops more than 30% by the third run, the CPU is thermally throttling — meaning the cooling system is failing or the thermal paste is dried out. |
| **Startup program scan** | Lists everything that runs at startup. Crypto miners, remote access tools left running, and crack activators all hide in startup entries. |

### Tier 2 — Useful verification

| Feature | Why it is planned |
|---|---|
| **Secure Boot + TPM status** | Windows 11 requires TPM 2.0 and Secure Boot. If a PC runs Win11 without these, something was bypassed — common on hardware that does not officially support Win11. |
| **Windows Update last date** | When was the last update installed? A machine not updated in 2+ years was either offline, had updates disabled, or is much older than claimed. |
| **Hidden partition detection** | Lists all partitions including hidden recovery ones. Some sellers hide data partitions or wipe evidence of previous use. |
| **Event log hardware errors** | Scans for disk read errors, memory errors, and driver crashes in the Windows event log — things that show up before hardware fully fails. |

### Tier 3 — Polish and usability

| Feature | Why it is planned |
|---|---|
| **Export to PDF** | A proper PDF report with the verdict highlighted is easier to share as proof or show to a third party. |
| **Side-by-side comparison mode** | Run on two PCs and compare results side by side — useful when choosing between two machines at the same time. |
| **Fan speed check** | Some WMI providers expose fan RPM. Abnormally high fan speeds at idle confirm thermal problems found by the temperature check. |
| **QR code on report** | Generate a QR code that encodes the verdict summary so you can scan it instantly with your phone and store it on the spot. |

---

## Contributing

Contributions are welcome. If you want to help improve PCSpecProbe:

1. **Fork or copy** the project
2. **Make your changes** in `check_pc.py`
3. **Test it** on a real Windows machine before submitting
4. **Submit a pull request** or share your changes — describe what you added and why

### Contribution guidelines

- Keep it **dependency-free** — no pip packages. The whole point is that it runs anywhere without installation. Use only Python's standard library and PowerShell/WMI calls.
- **Test on real hardware** — some WMI calls behave differently on different machines, OEM laptops, desktops, and VMs. Test your changes on more than one machine if possible.
- **Add to the report log** — any new check should also write its result to `_log_lines` so the saved `.txt` report stays complete.
- **Follow the existing pattern** — use `row_ok`, `row_warn`, `row_danger`, and `row_info` for output. Add issues to the `issues` list if something is suspicious so it appears in the final verdict.

### Ideas for contributions

If you are looking for somewhere to start, the **Upcoming Features** section above lists exactly what is planned. Pick any one of them and build it.

---

## Credits

**Created and maintained by Hykelauncher.**

PCSpecProbe was built out of personal frustration — after purchasing a PC with a registry-edited CPU label that made a slow machine appear fast and capable. This tool exists so that no one else has to find out the hard way.

If PCSpecProbe helped you avoid a bad purchase or catch a fake spec, please:
- Give credit to **Hykelauncher** when sharing the tool
- Share it with anyone who buys or sells second-hand PCs
- Star or link back to this project if you share it online

---

## Technical Notes

- **No pip packages** — uses only Python's standard library (`ctypes`, `winreg`, `subprocess`, `json`, `math`, `re`)
- **Data sources** — WMI, SMBIOS, Windows kernel API (`GlobalMemoryStatusEx`), registry, PowerShell `Get-StorageReliabilityCounter`, Software Protection Platform
- **Windows activation GUID** — `55c92734-d682-4d71-983e-d6ec3f16059f` is Microsoft's own hardcoded identifier for Windows in their Software Protection Platform, present and identical on every Windows machine ever made
- **SMART data** — uses `Get-PhysicalDisk | Get-StorageReliabilityCounter` (built into Windows PowerShell 4+, no third-party tools needed)
- **Battery data** — reads from `BatteryStaticData` and `BatteryFullChargedCapacity` WMI classes in the `root/wmi` namespace

---

## License

Free to use, share, and modify.  
**If you use or share this tool, credit Hykelauncher as the original developer.**  
If you improve it, share it forward.
