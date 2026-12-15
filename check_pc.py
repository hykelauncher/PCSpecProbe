#!/usr/bin/env python3
"""
PCSpecProbe — PC Spec Analyzer
Detects fake/tampered specs by cross-checking registry, SMBIOS, physical
hardware, SMART counters, battery, activation, network, USB, display, and benchmark.

Developer : Hykelauncher
No external pip packages required.
"""

import ctypes
import datetime
import json
import math
import os
import platform
import re
import subprocess
import sys
import time
import winreg

# ── ANSI colors ────────────────────────────────────────────────────────────

class C:
    RED    = '\033[91m'
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    BLUE   = '\033[94m'
    CYAN   = '\033[96m'
    WHITE  = '\033[97m'
    BOLD   = '\033[1m'
    DIM    = '\033[2m'
    RESET  = '\033[0m'


def _enable_ansi():
    if sys.platform == 'win32':
        try:
            ctypes.windll.kernel32.SetConsoleMode(
                ctypes.windll.kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass


# ── Shell helpers ──────────────────────────────────────────────────────────

def _ps(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-Command', cmd],
            capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception:
        return ''


def _ps_json(cmd: str, timeout: int = 30):
    raw = _ps(cmd + ' | ConvertTo-Json -Depth 3', timeout=timeout)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


# ── Data collectors ────────────────────────────────────────────────────────

def get_registry_cpu_name() -> str:
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                           r'HARDWARE\DESCRIPTION\System\CentralProcessor\0')
        val = winreg.QueryValueEx(k, 'ProcessorNameString')[0]
        winreg.CloseKey(k)
        return val.strip()
    except Exception:
        return 'N/A'


def get_wmi_cpu() -> dict:
    data = _ps_json(
        'Get-WmiObject Win32_Processor | Select-Object '
        'Name, NumberOfCores, NumberOfLogicalProcessors, '
        'MaxClockSpeed, L2CacheSize, L3CacheSize, ProcessorId, Manufacturer')
    if isinstance(data, list):
        data = data[0]
    return data or {}


def get_windows_reported_ram() -> int:
    class _MEM(ctypes.Structure):
        _fields_ = [
            ('dwLength',                ctypes.c_ulong),
            ('dwMemoryLoad',            ctypes.c_ulong),
            ('ullTotalPhys',            ctypes.c_ulonglong),
            ('ullAvailPhys',            ctypes.c_ulonglong),
            ('ullTotalPageFile',        ctypes.c_ulonglong),
            ('ullAvailPageFile',        ctypes.c_ulonglong),
            ('ullTotalVirtual',         ctypes.c_ulonglong),
            ('ullAvailVirtual',         ctypes.c_ulonglong),
            ('sullAvailExtendedVirtual',ctypes.c_ulonglong),
        ]
    s = _MEM()
    s.dwLength = ctypes.sizeof(s)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
    return s.ullTotalPhys


def get_ram_sticks() -> list:
    data = _ps_json(
        'Get-WmiObject Win32_PhysicalMemory | Select-Object '
        'DeviceLocator, Capacity, Speed, SMBIOSMemoryType, Manufacturer, PartNumber')
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


def get_gpus() -> list:
    data = _ps_json(
        'Get-WmiObject Win32_VideoController | Select-Object '
        'Name, AdapterRAM, DriverVersion, PNPDeviceID')
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


def get_disks() -> list:
    data = _ps_json(
        'Get-PhysicalDisk | Select-Object FriendlyName, Size, MediaType, BusType, HealthStatus')
    if not data:
        data = _ps_json(
            'Get-WmiObject Win32_DiskDrive | Select-Object Model, Size, InterfaceType')
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


def get_smart() -> list:
    data = _ps_json(
        'Get-PhysicalDisk | ForEach-Object {'
        '$r=$_|Get-StorageReliabilityCounter -ErrorAction SilentlyContinue;'
        '[PSCustomObject]@{Name=$_.FriendlyName;PowerOnHours=$r.PowerOnHours;'
        'ReadErrors=$r.ReadErrorsTotal;WriteErrors=$r.WriteErrorsTotal;'
        'Wear=$r.Wear;Temperature=$r.Temperature}}',
        timeout=45)
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


def get_motherboard() -> dict:
    data = _ps_json(
        '@{Manufacturer=(Get-WmiObject Win32_BaseBoard).Manufacturer;'
        'Product=(Get-WmiObject Win32_BaseBoard).Product;'
        'BIOSVersion=(Get-WmiObject Win32_BIOS).BIOSVersion;'
        'Serial=(Get-WmiObject Win32_BIOS).SerialNumber}')
    return data or {}


def get_system_info() -> dict:
    data = _ps_json(
        'Get-WmiObject Win32_ComputerSystem | Select-Object '
        'Manufacturer, Model, HypervisorPresent')
    if isinstance(data, list):
        data = data[0]
    return data or {}


def check_vm_indicators() -> list:
    signals = []
    sys_info = get_system_info()
    for field in ('Manufacturer', 'Model'):
        val = (sys_info.get(field) or '').lower()
        for kw in ('vmware', 'virtualbox', 'qemu', 'xen', 'innotek'):
            if kw in val:
                signals.append(f'System {field} is "{sys_info[field]}" — machine is a VM')
                break
    vm_vid = _ps(
        'Get-WmiObject Win32_VideoController | '
        'Where-Object {$_.Name -match "VMware SVGA|VirtualBox Graphics|QEMU Display|Hyper-V Video"} | '
        'Select-Object -ExpandProperty Name')
    if vm_vid:
        signals.append(f'VM graphics adapter: {vm_vid[:70]}')
    return signals


def get_network_adapters() -> list:
    data = _ps_json(
        'Get-NetAdapter | Where-Object {$_.MacAddress -ne $null -and $_.MacAddress -ne ""} | '
        'Select-Object Name, InterfaceDescription, MacAddress, LinkSpeed, PhysicalMediaType, Status')
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


def get_usb_info() -> dict:
    controllers = _ps_json(
        'Get-WmiObject Win32_USBController | Select-Object Name, Manufacturer')
    if controllers is None:
        controllers = []
    if isinstance(controllers, dict):
        controllers = [controllers]
    usb3_raw = _ps(
        '(Get-PnpDevice | Where-Object {'
        '$_.InstanceId -match "^USB" -and '
        '$_.FriendlyName -match "USB 3|SuperSpeed|xHCI|eXtensible"} | '
        'Measure-Object).Count')
    try:
        usb3 = int(usb3_raw.strip())
    except Exception:
        usb3 = 0
    return {'controllers': controllers, 'usb3_count': usb3}


def get_displays() -> list:
    vc_data = _ps_json(
        'Get-WmiObject Win32_VideoController | '
        'Select-Object CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate')
    if isinstance(vc_data, list):
        vc = vc_data[0]
    else:
        vc = vc_data or {}

    mon_raw = _ps(
        '$ms=Get-WmiObject WmiMonitorID -Namespace root/wmi -ErrorAction SilentlyContinue;'
        'if($ms){@($ms)|ForEach-Object{'
        '$n=$_.UserFriendlyName;'
        'if($n){[System.Text.Encoding]::ASCII.GetString($n-ne 0).Trim()}'
        'else{"Unknown"}}}else{"Unknown"}')

    names = [l.strip() for l in (mon_raw or '').splitlines() if l.strip()]
    if not names:
        names = ['Unknown']

    return [{
        'MonitorName': name,
        'ResH':      int(vc.get('CurrentHorizontalResolution') or 0),
        'ResV':      int(vc.get('CurrentVerticalResolution')   or 0),
        'RefreshHz': int(vc.get('CurrentRefreshRate')          or 0),
    } for name in names]


def get_battery() -> dict:
    static = _ps_json(
        'Get-WmiObject -Class BatteryStaticData -Namespace root/wmi '
        '-ErrorAction SilentlyContinue | Select-Object DesignedCapacity, DeviceName')
    full = _ps_json(
        'Get-WmiObject -Class BatteryFullChargedCapacity -Namespace root/wmi '
        '-ErrorAction SilentlyContinue | Select-Object FullChargedCapacity')
    status = _ps_json(
        'Get-WmiObject Win32_Battery -ErrorAction SilentlyContinue | '
        'Select-Object BatteryStatus, EstimatedChargeRemaining, Name')

    if isinstance(static, list):  static  = static[0]
    if isinstance(full, list):    full    = full[0]
    if isinstance(status, list):  status  = status[0]
    static = static or {}; full = full or {}; status = status or {}

    design  = int(static.get('DesignedCapacity')         or 0)
    current = int(full.get('FullChargedCapacity')        or 0)
    charge  = int(status.get('EstimatedChargeRemaining') or -1)
    name    = (static.get('DeviceName') or status.get('Name') or '').strip()

    if design == 0 and current == 0:
        return {}
    return {'Name': name or 'Battery', 'DesignCapacity': design,
            'FullCapacity': current, 'Charge': charge}


def get_activation() -> dict:
    cmd = (
        '$q="SELECT Name,LicenseStatus FROM SoftwareLicensingProduct '
        "WHERE ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' "
        'AND PartialProductKey IS NOT NULL";'
        'Get-WmiObject -Query $q | Select-Object Name, LicenseStatus'
    )
    data = _ps_json(cmd)
    if isinstance(data, list):
        data = data[0]
    return data or {}


def get_uptime() -> dict:
    data = _ps_json(
        '$os=Get-WmiObject Win32_OperatingSystem;'
        '$b=[Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime);'
        '$u=(Get-Date)-$b;'
        '[PSCustomObject]@{LastBoot=$b.ToString("yyyy-MM-dd HH:mm:ss");'
        'TotalDays=[math]::Round($u.TotalDays,1);TotalHours=[int]$u.TotalHours}')
    if isinstance(data, list):
        data = data[0]
    return data or {}


def get_cpu_temps() -> list:
    data = _ps_json(
        'Get-WmiObject MSAcpi_ThermalZoneTemperature -Namespace root/wmi '
        '-ErrorAction SilentlyContinue | '
        'Select-Object InstanceName,'
        '@{N="TempC";E={[math]::Round(($_.CurrentTemperature/10)-273.15,1)}}')
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


CRASH_DAYS = 90

# Common bugcheck (BSOD) codes → (name, likely cause)
_BUGCHECKS = {
    0x0A:  ('IRQL_NOT_LESS_OR_EQUAL',          'driver or RAM'),
    0x1A:  ('MEMORY_MANAGEMENT',               'RAM'),
    0x1E:  ('KMODE_EXCEPTION_NOT_HANDLED',     'driver'),
    0x3B:  ('SYSTEM_SERVICE_EXCEPTION',        'driver'),
    0x50:  ('PAGE_FAULT_IN_NONPAGED_AREA',     'RAM or driver'),
    0x7A:  ('KERNEL_DATA_INPAGE_ERROR',        'disk'),
    0x77:  ('KERNEL_STACK_INPAGE_ERROR',       'disk'),
    0x7E:  ('SYSTEM_THREAD_EXCEPTION_NOT_HANDLED', 'driver'),
    0x9F:  ('DRIVER_POWER_STATE_FAILURE',      'driver / sleep'),
    0xD1:  ('DRIVER_IRQL_NOT_LESS_OR_EQUAL',   'driver'),
    0xEF:  ('CRITICAL_PROCESS_DIED',           'system files or disk'),
    0xF4:  ('CRITICAL_OBJECT_TERMINATION',     'disk'),
    0x101: ('CLOCK_WATCHDOG_TIMEOUT',          'CPU'),
    0x10D: ('WDF_VIOLATION',                   'driver'),
    0x116: ('VIDEO_TDR_FAILURE',               'GPU'),
    0x117: ('VIDEO_TDR_TIMEOUT_DETECTED',      'GPU'),
    0x119: ('VIDEO_SCHEDULER_INTERNAL_ERROR',  'GPU'),
    0x124: ('WHEA_UNCORRECTABLE_ERROR',        'hardware — CPU/RAM/overheating'),
    0x133: ('DPC_WATCHDOG_VIOLATION',          'driver or SSD firmware'),
    0x139: ('KERNEL_SECURITY_CHECK_FAILURE',   'driver or RAM'),
    0x154: ('UNEXPECTED_STORE_EXCEPTION',      'disk'),
}


def _bugcheck_label(code: int) -> str:
    name, cause = _BUGCHECKS.get(code, ('unknown code', ''))
    return f'0x{code:X} {name}' + (f' ({cause})' if cause else '')


def get_crash_history(days: int = CRASH_DAYS) -> dict:
    """Read BSODs (1001), unexpected restarts (41) and log clears (104)."""
    data = _ps_json(
        f'$since=(Get-Date).AddDays(-{days});'
        "$ev=Get-WinEvent -FilterHashtable @{LogName='System';Id=41,1001,104;"
        'StartTime=$since} -ErrorAction SilentlyContinue | Where-Object {'
        "($_.Id -eq 41 -and $_.ProviderName -match 'Kernel-Power') -or "
        "($_.Id -eq 1001 -and $_.ProviderName -match 'SystemErrorReporting|BugCheck') -or "
        "($_.Id -eq 104 -and $_.ProviderName -match 'Eventlog')};"
        '$old=Get-WinEvent -LogName System -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue;'
        '[PSCustomObject]@{'
        'Oldest=$(if($old){$old.TimeCreated.ToString("s")}else{""});'
        'Events=@($ev | ForEach-Object {[PSCustomObject]@{Id=$_.Id;'
        'Time=$_.TimeCreated.ToString("s");'
        'P0=$(if($_.Properties.Count){[string]$_.Properties[0].Value}else{""})}})}',
        timeout=60)
    if isinstance(data, list):
        data = data[0] if data else None
    if not isinstance(data, dict):
        return {'ok': False}

    events = data.get('Events') or []
    if isinstance(events, dict):
        events = [events]

    def _ts(s):
        try:
            return datetime.datetime.strptime(s[:19], '%Y-%m-%dT%H:%M:%S')
        except Exception:
            return None

    crashes, power_losses, clears = [], [], []
    for e in events:
        t, p0 = _ts(e.get('Time') or ''), (e.get('P0') or '').strip()
        if t is None:
            continue
        if e.get('Id') == 1001:
            m = re.match(r'0x([0-9a-fA-F]+)', p0)
            crashes.append((t, int(m.group(1), 16) if m else None))
        elif e.get('Id') == 41:
            try:
                code = int(p0)
            except ValueError:
                code = 0
            power_losses.append((t, code))
        elif e.get('Id') == 104:
            clears.append(t)

    # A Kernel-Power 41 with a bugcheck code but no matching 1001 event is a
    # crash whose dump failed to write — count it as a crash too.
    for t, code in power_losses:
        if code and not any(abs((t - ct).total_seconds()) < 600 for ct, _ in crashes):
            crashes.append((t, code))
    hard_offs = [t for t, code in power_losses if not code]

    crashes.sort(key=lambda x: x[0], reverse=True)
    return {
        'ok': True,
        'crashes': crashes,
        'hard_offs': sorted(hard_offs, reverse=True),
        'clears': sorted(clears, reverse=True),
        'oldest': _ts(data.get('Oldest') or ''),
    }


# ── Benchmark ──────────────────────────────────────────────────────────────

def run_benchmark(n: int = 1_000_000) -> float:
    t = time.perf_counter()
    acc = 0.0
    for i in range(1, n + 1):
        acc += math.sqrt(i) * math.log(i)
    return time.perf_counter() - t


_BENCH_REF = {
    'celeron': (3.0, 12.0), 'pentium': (3.0, 10.0),
    'core i3': (1.5,  5.0), 'core i5': (1.2,  4.0),
    'core i7': (1.0,  3.5), 'core i9': (0.8,  2.8),
    'ryzen 3': (1.5,  5.0), 'ryzen 5': (1.2,  4.0),
    'ryzen 7': (1.0,  3.5), 'ryzen 9': (0.8,  2.8),
    'xeon':    (1.0,  4.5),
}


def check_benchmark(cpu_name: str, elapsed: float):
    cn = _normalize_cpu(cpu_name)
    for tier, (fast, slow) in _BENCH_REF.items():
        if tier in cn:
            if elapsed < fast * 0.55: return 'fast', tier
            if elapsed > slow * 1.8:  return 'slow', tier
            return 'ok', tier
    return 'unknown', None


# ── Validation tables ──────────────────────────────────────────────────────

_CORE_EXP = {
    'celeron': (1,  2), 'pentium': (2,  2),
    'core i3': (2,  8), 'core i5': (2, 14),
    'core i7': (4, 24), 'core i9': (6, 24),
    'ryzen 3': (4,  6), 'ryzen 5': (6, 16),
    'ryzen 7': (8, 16), 'ryzen 9': (12, 24),
}

_L3_MIN_KB = {
    'celeron':  512, 'pentium':  512,
    'core i3': 3072, 'core i5': 6144,
    'core i7': 8192, 'core i9': 16384,
    'ryzen 3': 4096, 'ryzen 5': 16384,
    'ryzen 7': 16384,'ryzen 9': 32768,
}

_LICENSE = {
    0: 'Unlicensed', 1: 'Licensed (Genuine)',
    2: 'Out-of-box grace period', 3: 'Out-of-tolerance grace period',
    4: 'Non-genuine grace period', 5: 'Notification mode (NOT genuine)',
    6: 'Extended grace period',
}

_MEM_TYPES = {20:'DDR', 21:'DDR2', 24:'DDR3', 26:'DDR4', 34:'DDR5'}


def _mem_type(code) -> str:
    return _MEM_TYPES.get(int(code or 0), f'Type-{code}')


def _normalize_cpu(name: str) -> str:
    return re.sub(r'\(tm\)|\(r\)|[®™]', '', name.lower()).strip()


def _tier(cpu_name: str):
    cn = _normalize_cpu(cpu_name)
    for t in _CORE_EXP:
        if t in cn:
            return t
    return None


# ── Print helpers ──────────────────────────────────────────────────────────

W = 64


def _box_top(title: str):
    inner = f'  {title}  '
    pad   = W - len(inner) - 2
    print(f'\n{C.BOLD}{C.CYAN}┌{inner}{"─"*pad}┐{C.RESET}')


def _box_bot():
    print(f'{C.BOLD}{C.CYAN}└{"─"*(W-2)}┘{C.RESET}')


def _row(icon, color, label, value, note='', indent=2):
    sp = ' ' * indent
    n  = f'  {C.DIM}({note}){C.RESET}' if note else ''
    print(f'{sp}{color}{icon}{C.RESET} {label:<30} {color if icon != "→" else C.WHITE}{value}{C.RESET}{n}')


def row_ok    (l, v, note='', indent=2): _row('✔', C.GREEN,  l, v, note, indent)
def row_warn  (l, v, note='', indent=2): _row('⚠', C.YELLOW, l, v, note, indent)
def row_info  (l, v, note='', indent=2): _row('→', C.BLUE,   l, v, note, indent)


def row_danger(label, value, note='', indent=2):
    sp = ' ' * indent
    print(f'{sp}{C.RED}✘{C.RESET} {label:<30} {C.RED}{C.BOLD}{value}{C.RESET}')
    if note:
        print(f'{" "*(indent+3)}{C.RED}↳ {note}{C.RESET}')


# ── Report log ─────────────────────────────────────────────────────────────

_log_lines: list = []


def _log(text: str):
    _log_lines.append(text)


def save_report(path: str):
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(_log_lines))


# ── Main ───────────────────────────────────────────────────────────────────

def main():
    _enable_ansi()
    if hasattr(sys.stdout, 'reconfigure'):
        try:
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass
    issues: list = []

    print(f'\n{C.BOLD}{C.CYAN}╔{"═"*W}╗{C.RESET}')
    print(f'{C.BOLD}{C.CYAN}║{"  PCSpecProbe — Real Hardware Detector":<{W}}║{C.RESET}')
    print(f'{C.BOLD}{C.CYAN}║{"  by Hykelauncher":<{W}}║{C.RESET}')
    print(f'{C.BOLD}{C.CYAN}║{"  Probing specs against actual hardware...":<{W}}║{C.RESET}')
    print(f'{C.BOLD}{C.CYAN}╚{"═"*W}╝{C.RESET}')

    ts = time.strftime('%Y-%m-%d %H:%M:%S')
    _log(f'PCSpecProbe Report — by Hykelauncher — {ts}')
    _log('=' * 66)

    # ── Collect all data first ─────────────────────────────────────────────
    print(f'\n  {C.DIM}Collecting hardware data, please wait...{C.RESET}', end='', flush=True)
    reg_cpu    = get_registry_cpu_name()
    wmi_cpu    = get_wmi_cpu()
    sys_info   = get_system_info()
    vm_flags   = check_vm_indicators()
    ram_win    = get_windows_reported_ram()
    ram_stks   = get_ram_sticks()
    gpus       = get_gpus()
    disks      = get_disks()
    smart      = get_smart()
    mb         = get_motherboard()
    nets       = get_network_adapters()
    usb        = get_usb_info()
    displays   = get_displays()
    battery    = get_battery()
    activation = get_activation()
    uptime     = get_uptime()
    cpu_temps  = get_cpu_temps()
    crash_hist = get_crash_history()
    print(f'\r  {C.GREEN}Data collected.{C.RESET}                          \n')

    # ── CPU ────────────────────────────────────────────────────────────────
    _box_top('CPU')
    wmi_name = (wmi_cpu.get('Name') or '').strip()
    cores    = int(wmi_cpu.get('NumberOfCores') or 0)
    logical  = int(wmi_cpu.get('NumberOfLogicalProcessors') or 0)
    max_mhz  = int(wmi_cpu.get('MaxClockSpeed') or 0)
    l2_kb    = int(wmi_cpu.get('L2CacheSize') or 0)
    l3_kb    = int(wmi_cpu.get('L3CacheSize') or 0)
    proc_id  = (wmi_cpu.get('ProcessorId') or 'N/A').strip()

    row_info('Registry label (editable)', reg_cpu)
    row_info('SMBIOS / WMI label',        wmi_name or 'N/A')
    _log('\nCPU')
    _log(f'  Registry label : {reg_cpu}')
    _log(f'  SMBIOS label   : {wmi_name}')

    if reg_cpu and wmi_name and reg_cpu.lower() != wmi_name.lower():
        row_danger('NAME MISMATCH DETECTED', 'Registry != SMBIOS hardware',
                   f'Registry: "{reg_cpu}" | Hardware: "{wmi_name}"')
        issues.append(f'CPU name tampered — Registry: "{reg_cpu}" vs SMBIOS: "{wmi_name}"')
        _log(f'  !! NAME MISMATCH: registry="{reg_cpu}" smbios="{wmi_name}"')
    else:
        row_ok('CPU name verified', wmi_name or reg_cpu)

    row_ok('Physical cores',     str(cores)   if cores   else 'N/A')
    row_ok('Logical processors', str(logical) if logical else 'N/A')
    row_ok('Max clock speed',    f'{max_mhz:,} MHz' if max_mhz else 'N/A')
    row_ok('L2 cache',           f'{l2_kb:,} KB'    if l2_kb   else 'N/A')
    row_ok('L3 cache',           f'{l3_kb:,} KB'    if l3_kb   else 'N/A')
    row_info('Hardware Processor ID', proc_id)
    _log(f'  Cores        : {cores} physical / {logical} logical')
    _log(f'  Max speed    : {max_mhz} MHz')
    _log(f'  L2/L3 cache  : {l2_kb} KB / {l3_kb} KB')
    _log(f'  Processor ID : {proc_id}')

    claimed = wmi_name or reg_cpu
    tier    = _tier(claimed)

    if tier and cores:
        lo, hi = _CORE_EXP[tier]
        if cores < lo:
            row_danger('CORE COUNT MISMATCH',
                       f'Only {cores} cores for claimed {tier.upper()}',
                       f'Expected {lo}-{hi} cores for this tier')
            issues.append(f'Core count ({cores}) too low for {tier} — expected {lo}-{hi}')
            _log(f'  !! CORE COUNT: {cores} below {lo} for {tier}')
        else:
            row_ok('Core count matches tier', f'{cores} cores (expected {lo}-{hi} for {tier})')

    if tier and l3_kb:
        min_l3 = _L3_MIN_KB.get(tier, 0)
        if l3_kb < min_l3:
            row_danger('L3 CACHE TOO SMALL',
                       f'{l3_kb:,} KB for claimed {tier.upper()}',
                       f'Expected >= {min_l3:,} KB for this tier')
            issues.append(f'L3 cache ({l3_kb}KB) too small for {tier} — expected >={min_l3}KB')
            _log(f'  !! L3 CACHE: {l3_kb}KB below {min_l3}KB for {tier}')
        else:
            row_ok('L3 cache matches tier', f'{l3_kb:,} KB (min {min_l3:,} KB for {tier})')

    # CPU temperature
    if cpu_temps:
        print(f'\n  {C.DIM}Thermal zones:{C.RESET}')
        _log('  Thermal zones:')
        for zone in cpu_temps[:4]:
            tc        = zone.get('TempC') or 0
            zone_name = (zone.get('InstanceName') or '').split('\\')[-1][:20]
            if tc and tc > 0:
                if tc > 80:
                    row_danger(f'  Temp [{zone_name}]', f'{tc} C  CRITICAL', indent=4)
                    issues.append(f'CPU temperature critical at idle: {tc}C')
                elif tc > 65:
                    row_warn(f'  Temp [{zone_name}]', f'{tc} C  (hot at idle)', indent=4)
                else:
                    row_ok(f'  Temp [{zone_name}]', f'{tc} C', indent=4)
                _log(f'    {zone_name}: {tc}C')
    else:
        row_info('Temperature', 'Not available on this system (normal on some hardware)')
    _box_bot()

    # ── VM check ───────────────────────────────────────────────────────────
    if vm_flags:
        _box_top('VIRTUAL MACHINE DETECTED')
        for sig in vm_flags:
            row_danger('VM SIGNAL', sig, 'All specs may be virtualised — unreliable')
            _log(f'  VM signal: {sig}')
        issues.append('Running inside a virtual machine — specs cannot be trusted')
        _box_bot()

    # ── RAM ────────────────────────────────────────────────────────────────
    _box_top('RAM')
    win_gb   = ram_win / 1024**3
    phys_cap = sum(int(s.get('Capacity') or 0) for s in ram_stks)
    phys_gb  = phys_cap / 1024**3
    non_empty= [s for s in ram_stks if int(s.get('Capacity') or 0) > 0]

    row_info('Windows API total',       f'{win_gb:.1f} GB')
    row_ok  ('Physical sticks found',   str(len(non_empty)))
    row_ok  ('Physical total capacity', f'{phys_gb:.1f} GB')
    _log('\nRAM')
    _log(f'  Windows reports: {win_gb:.1f} GB')
    _log(f'  Physical sticks: {len(non_empty)} stick(s), {phys_gb:.1f} GB total')

    if phys_cap and abs(phys_gb - win_gb) > 1.0:
        row_danger('RAM SIZE MISMATCH',
                   f'Sticks: {phys_gb:.1f} GB  Windows: {win_gb:.1f} GB',
                   'BIOS or registry reporting incorrect size')
        issues.append(f'RAM mismatch — sticks: {phys_gb:.1f}GB, Windows reports: {win_gb:.1f}GB')
        _log(f'  !! RAM MISMATCH: {phys_gb:.1f}GB vs {win_gb:.1f}GB')
    elif phys_cap:
        row_ok('RAM size consistent', f'{phys_gb:.1f} GB matches physical hardware')

    if non_empty:
        print(f'\n  {C.DIM}Physical stick detail:{C.RESET}')
        for s in ram_stks:
            cap  = int(s.get('Capacity') or 0) / 1024**3
            slot = s.get('DeviceLocator') or '?'
            spd  = s.get('Speed') or '?'
            mt   = _mem_type(s.get('SMBIOSMemoryType'))
            mfr  = (s.get('Manufacturer') or '').strip() or '?'
            pn   = (s.get('PartNumber')   or '').strip() or '?'
            if cap > 0:
                row_ok(slot, f'{cap:.0f} GB  {mt}  @ {spd} MHz  |  {mfr}  {pn}', indent=4)
                _log(f'  Stick [{slot}]: {cap:.0f}GB {mt} @{spd}MHz {mfr} {pn}')
            else:
                row_info(slot, 'Empty slot', indent=4)
    _box_bot()

    # ── GPU ────────────────────────────────────────────────────────────────
    _box_top('GPU')
    _log('\nGPU')
    for i, g in enumerate(gpus, 1):
        name   = (g.get('Name') or 'Unknown').strip()
        vram   = int(g.get('AdapterRAM') or 0)
        drv    = g.get('DriverVersion') or 'N/A'
        pnp    = (g.get('PNPDeviceID') or '')[:55]
        vram_g = vram / 1024**3 if vram > 0 else 0
        row_ok(f'GPU {i}', name)
        if vram_g: row_ok('  VRAM', f'{vram_g:.1f} GB')
        row_ok('  Driver', drv)
        row_info('  PNP ID', pnp)
        _log(f'  GPU {i}: {name}  VRAM:{vram_g:.1f}GB  Driver:{drv}')
    if not gpus:
        row_warn('GPU', 'Could not retrieve GPU info')
    _box_bot()

    # ── Display ────────────────────────────────────────────────────────────
    _box_top('DISPLAY')
    _log('\nDisplay')
    for i, d in enumerate(displays, 1):
        mname = d.get('MonitorName') or 'Unknown'
        res_h = d.get('ResH') or 0
        res_v = d.get('ResV') or 0
        hz    = d.get('RefreshHz') or 0
        row_ok(f'Monitor {i}', mname)
        if res_h and res_v: row_ok('  Resolution',   f'{res_h} x {res_v}')
        if hz:              row_ok('  Refresh rate', f'{hz} Hz')
        _log(f'  Monitor {i}: {mname}  {res_h}x{res_v}  {hz}Hz')
    if not displays:
        row_warn('Display', 'Could not retrieve display info')
    _box_bot()

    # ── Storage ────────────────────────────────────────────────────────────
    _box_top('STORAGE')
    _log('\nStorage')
    for i, d in enumerate(disks, 1):
        name   = (d.get('FriendlyName') or d.get('Model') or 'Unknown').strip()
        sz_b   = int(d.get('Size') or 0)
        sz_g   = sz_b / 1024**3
        media  = d.get('MediaType')  or 'Unknown'
        bus    = d.get('BusType')    or d.get('InterfaceType') or 'N/A'
        health = (d.get('HealthStatus') or 'Unknown').strip()
        line   = f'{sz_g:.1f} GB  |  {media}  |  bus: {bus}'
        if health not in ('Healthy', 'Unknown', ''):
            row_warn(f'Drive {i}: {name}', line, f'Health: {health}')
        else:
            row_ok(f'Drive {i}: {name}', line)
        _log(f'  Drive {i}: {name}  {sz_g:.1f}GB  {media}  {bus}  health:{health}')
    if not disks:
        row_warn('Drives', 'Could not retrieve disk info')
    _box_bot()

    # ── SMART ──────────────────────────────────────────────────────────────
    _box_top('SMART DISK HEALTH')
    _log('\nSMART Disk Health')
    if smart:
        for s in smart:
            dname = (s.get('Name') or 'Unknown').strip()
            poh   = s.get('PowerOnHours')
            wear  = s.get('Wear')
            rderr = s.get('ReadErrors')
            wrerr = s.get('WriteErrors')
            temp  = s.get('Temperature')
            print(f'\n  {C.DIM}{dname}{C.RESET}')
            _log(f'  {dname}:')

            if poh is not None:
                poh = int(poh)
                label = f'{poh:,} hours  ({poh/24:.0f} days powered on)'
                if poh > 20000:
                    row_danger('  Power-on hours', label,
                               'Very heavy use — definitely not a new drive', indent=4)
                    issues.append(f'Drive "{dname}": {poh:,} power-on hours — not new')
                elif poh > 5000:
                    row_warn('  Power-on hours', label, 'Significant prior use', indent=4)
                else:
                    row_ok('  Power-on hours', label, indent=4)
                _log(f'    Power-on hours: {poh}')

            if wear is not None and int(wear) > 0:
                wear = int(wear)
                if wear < 50:
                    row_danger('  SSD wear remaining', f'{wear}%',
                               'More than half worn out — heavily used', indent=4)
                    issues.append(f'Drive "{dname}": SSD wear {wear}% remaining — heavily used')
                elif wear < 80:
                    row_warn('  SSD wear remaining', f'{wear}%', 'Noticeable wear', indent=4)
                else:
                    row_ok('  SSD wear remaining', f'{wear}%', indent=4)
                _log(f'    SSD wear: {wear}%')

            if rderr is not None:
                if int(rderr) > 0:
                    row_warn('  Read errors', str(rderr), 'Non-zero — monitor closely', indent=4)
                else:
                    row_ok('  Read errors', '0', indent=4)
                _log(f'    Read errors: {rderr}')

            if wrerr is not None:
                if int(wrerr) > 0:
                    row_warn('  Write errors', str(wrerr), 'Non-zero — monitor closely', indent=4)
                else:
                    row_ok('  Write errors', '0', indent=4)
                _log(f'    Write errors: {wrerr}')

            if temp is not None and int(temp) > 0:
                t = int(temp)
                if t > 50:
                    row_warn('  Drive temperature', f'{t} C', 'Running hot', indent=4)
                else:
                    row_ok('  Drive temperature', f'{t} C', indent=4)
                _log(f'    Temperature: {t}C')
    else:
        row_info('SMART data', 'Not available (may need to run as Administrator)')
        _log('  SMART data not available')
    _box_bot()

    # ── Motherboard ────────────────────────────────────────────────────────
    _box_top('MOTHERBOARD & BIOS')
    mfr    = mb.get('Manufacturer') or 'N/A'
    prod   = mb.get('Product')      or 'N/A'
    bios_v = mb.get('BIOSVersion')
    if isinstance(bios_v, list):
        bios_v = ', '.join(str(x) for x in bios_v)
    serial = (mb.get('Serial') or 'N/A').strip()

    row_ok('Manufacturer', mfr)
    row_ok('Model',        prod)
    row_ok('BIOS version', str(bios_v or 'N/A'))
    oem = ('0', 'to be filled by o.e.m.', 'n/a', '', 'default string')
    if serial.lower() in oem:
        row_warn('Serial number', serial, 'Generic OEM value')
    else:
        row_info('Serial number', serial)
    _log(f'\nMotherboard')
    _log(f'  Manufacturer : {mfr}')
    _log(f'  Model        : {prod}')
    _log(f'  BIOS version : {bios_v}')
    _log(f'  Serial       : {serial}')
    _box_bot()

    # ── System ────────────────────────────────────────────────────────────
    _box_top('SYSTEM')
    sys_mfr   = sys_info.get('Manufacturer') or 'N/A'
    sys_model = sys_info.get('Model')        or 'N/A'
    row_ok('System maker',  sys_mfr)
    row_ok('System model',  sys_model)
    row_ok('OS',            platform.platform())
    row_ok('Architecture',  platform.machine())
    _log(f'\nSystem: {sys_mfr} {sys_model}  OS: {platform.platform()}')
    _box_bot()

    # ── Network ────────────────────────────────────────────────────────────
    _box_top('NETWORK ADAPTERS')
    _log('\nNetwork Adapters')
    if nets:
        for i, n in enumerate(nets, 1):
            desc   = (n.get('InterfaceDescription') or n.get('Name') or 'Unknown').strip()
            mac    = n.get('MacAddress') or 'N/A'
            speed  = n.get('LinkSpeed')  or 'N/A'
            status = (n.get('Status') or '').strip()
            dl = desc.lower()
            wifi_tag = ''
            if   '802.11ax' in dl or 'wi-fi 6' in dl or ' ax' in dl: wifi_tag = '  [WiFi 6 / 802.11ax]'
            elif '802.11ac' in dl or 'wi-fi 5' in dl or ' ac' in dl: wifi_tag = '  [WiFi 5 / 802.11ac]'
            elif '802.11n'  in dl or 'wi-fi 4' in dl:                wifi_tag = '  [WiFi 4 / 802.11n]'
            row_ok(f'Adapter {i}', desc + wifi_tag)
            row_ok('  MAC address', mac)
            if speed and speed != 'N/A': row_ok('  Link speed', str(speed))
            if status: row_info('  Status', status)
            _log(f'  Adapter {i}: {desc}  MAC:{mac}  Speed:{speed}')
    else:
        row_warn('Network', 'Could not retrieve adapter info')
    _box_bot()

    # ── USB ────────────────────────────────────────────────────────────────
    _box_top('USB PORTS')
    _log('\nUSB')
    usb_ctrl  = usb.get('controllers') or []
    usb3_cnt  = usb.get('usb3_count') or 0
    for c in usb_ctrl:
        name = (c.get('Name') or 'Unknown').strip()
        mfr  = (c.get('Manufacturer') or '').strip()
        row_ok('Controller', f'{name}  {mfr}'.strip())
        _log(f'  Controller: {name} {mfr}')
    if usb3_cnt > 0:
        row_ok('USB 3.x ports/hubs', f'{usb3_cnt} SuperSpeed-capable found')
        _log(f'  USB 3.x count: {usb3_cnt}')
    else:
        row_warn('USB 3.x', 'No USB 3 controllers detected',
                 'Machine may only have USB 2.0 ports')
        _log('  USB 3.x: none detected')
    _box_bot()

    # ── Battery ────────────────────────────────────────────────────────────
    if battery:
        _box_top('BATTERY HEALTH')
        _log('\nBattery')
        design  = battery.get('DesignCapacity', 0)
        current = battery.get('FullCapacity',   0)
        charge  = battery.get('Charge', -1)
        bname   = battery.get('Name', 'Battery')
        row_info('Battery',          bname)
        if design  > 0: row_ok('Design capacity',   f'{design:,} mWh')
        if current > 0: row_ok('Current max cap.',  f'{current:,} mWh')
        if charge >= 0: row_info('Current charge',  f'{charge}%')
        _log(f'  Design: {design} mWh  Current: {current} mWh  Charge: {charge}%')
        if design > 0 and current > 0:
            hp = (current / design) * 100
            label = f'{hp:.1f}% of original capacity'
            if hp < 60:
                row_danger('BATTERY HEALTH', label,
                           'Very degraded — indicates heavy prior use or old age')
                issues.append(f'Battery health {hp:.1f}% — very degraded, machine is old')
                _log(f'  !! Battery health: {hp:.1f}% (very low)')
            elif hp < 80:
                row_warn('Battery health', label, 'Moderate wear')
                _log(f'  Battery health: {hp:.1f}% (worn)')
            else:
                row_ok('Battery health', label)
                _log(f'  Battery health: {hp:.1f}% (good)')
        _box_bot()

    # ── Uptime ─────────────────────────────────────────────────────────────
    _box_top('UPTIME / LAST BOOT')
    _log('\nUptime')
    last_boot   = uptime.get('LastBoot')    or 'N/A'
    total_days  = float(uptime.get('TotalDays')  or 0)
    total_hours = int(uptime.get('TotalHours') or 0)
    row_info('Last boot time', last_boot)
    row_info('Current uptime', f'{total_days:.1f} days  ({total_hours} hours)')
    _log(f'  Last boot: {last_boot}  Uptime: {total_days} days')
    if total_days > 60:
        row_danger('VERY LONG UPTIME', f'{total_days:.0f} days without restart',
                   'Likely a display/demo unit or server — never shut down')
        issues.append(f'Uptime {total_days:.0f} days — suspicious for personal PC being sold')
        _log(f'  !! UPTIME: {total_days} days (very high)')
    elif total_days > 14:
        row_warn('Long uptime', f'{total_days:.1f} days',
                 'Over 2 weeks without restart — could be a display unit')
        _log(f'  Uptime: {total_days} days (notable)')
    else:
        row_ok('Uptime normal', f'{total_days:.1f} days')
    _box_bot()

    # ── Crash history (BSOD) ───────────────────────────────────────────────
    _box_top(f'CRASH HISTORY (LAST {CRASH_DAYS} DAYS)')
    _log(f'\nCrash History (last {CRASH_DAYS} days)')
    if not crash_hist.get('ok'):
        row_warn('Crash history', 'Could not read the Windows event log')
        _log('  Crash history: unreadable')
    else:
        crashes   = crash_hist['crashes']
        hard_offs = crash_hist['hard_offs']
        clears    = crash_hist['clears']
        oldest    = crash_hist['oldest']
        if oldest:
            cover = (datetime.datetime.now() - oldest).days
            row_info('Event log starts', oldest.strftime('%Y-%m-%d'),
                     f'{cover} days of history')
            _log(f'  Event log starts: {oldest:%Y-%m-%d} ({cover} days)')
            if cover < CRASH_DAYS:
                row_warn('Short history', f'only {cover} days',
                         'Fresh Windows install or log was cleared — older crashes hidden')
        n = len(crashes)
        if n >= 3:
            row_danger('BLUE SCREEN CRASHES', f'{n} in {CRASH_DAYS} days',
                       'Frequent crashes — likely a hardware or driver fault')
            issues.append(f'{n} blue-screen (BSOD) crashes in the last {CRASH_DAYS} days')
        elif n:
            row_warn('Blue screen crashes', f'{n} in {CRASH_DAYS} days',
                     'Occasional — ask the seller what caused it')
        else:
            row_ok('Blue screen crashes', 'None')
        _log(f'  BSOD crashes: {n}')
        for t, code in crashes[:5]:
            lbl = _bugcheck_label(code) if code is not None else 'code unknown'
            row_info(f'  {t:%Y-%m-%d %H:%M}', lbl, indent=2)
            _log(f'    {t:%Y-%m-%d %H:%M}  {lbl}')
        if n > 5:
            row_info('  ...', f'{n - 5} more')

        h = len(hard_offs)
        if h >= 5:
            row_warn('Sudden power-offs', f'{h} in {CRASH_DAYS} days',
                     'Power loss or forced off — check battery / charger / freezes')
        elif h:
            row_info('Sudden power-offs', f'{h}', 'Power loss or power button held')
        else:
            row_ok('Sudden power-offs', 'None')
        _log(f'  Sudden power-offs: {h}')

        if clears:
            row_warn('System log was cleared', clears[0].strftime('%Y-%m-%d %H:%M'),
                     'Someone wiped the event log — crash history may be hidden')
            _log(f'  !! System log cleared on {clears[0]:%Y-%m-%d %H:%M}')
    _box_bot()

    # ── Windows activation ─────────────────────────────────────────────────
    _box_top('WINDOWS ACTIVATION')
    _log('\nWindows Activation')
    lic_status = int(activation.get('LicenseStatus') or 0)
    lic_name   = (activation.get('Name') or '').strip()
    lic_label  = _LICENSE.get(lic_status, f'Unknown ({lic_status})')
    row_info('Edition', lic_name or 'N/A')
    if lic_status == 1:
        row_ok('Activation status', lic_label)
        _log(f'  Activation: GENUINE')
    elif lic_status == 0 and not lic_name:
        row_warn('Activation status', 'Could not read — run as Administrator for full info')
        _log('  Activation: unreadable (needs admin)')
    else:
        row_danger('NOT GENUINELY LICENSED', lic_label,
                   'Windows is not properly activated — possible pirated copy')
        issues.append(f'Windows not genuine: {lic_label}')
        _log(f'  !! Activation: {lic_label}')
    _box_bot()

    # ── Benchmark ──────────────────────────────────────────────────────────
    _box_top('CPU PERFORMANCE BENCHMARK')
    print(f'  {C.DIM}Running single-threaded test (1 M sqrt+log ops)...{C.RESET}',
          end='', flush=True)
    elapsed = run_benchmark()
    print(f'\r  {C.GREEN}Benchmark done.{C.RESET}                                    ')
    row_ok('Time elapsed', f'{elapsed:.3f} s')
    _log(f'\nBenchmark: {elapsed:.3f} s (1M sqrt+log iterations)')

    bstatus, btier = check_benchmark(wmi_name or reg_cpu, elapsed)
    if bstatus == 'slow':
        row_danger('PERFORMANCE TOO SLOW',
                   f'{elapsed:.2f} s — far below expected for {btier.upper()}',
                   'CPU may be throttled, damaged, or a fake chip')
        issues.append(f'Benchmark {elapsed:.2f}s too slow for {btier} — possible fake/throttled CPU')
        _log(f'  !! SLOW: {elapsed:.2f}s for {btier}')
    elif bstatus == 'fast':
        row_ok('Performance is good', f'{elapsed:.2f} s (fast — high-perf mode)')
        _log(f'  Benchmark fast for {btier}')
    elif bstatus == 'ok':
        row_ok('Performance matches tier', f'{elapsed:.2f} s (normal for {btier})')
        _log(f'  Benchmark OK for {btier}')
    else:
        row_info('Performance', f'{elapsed:.2f} s (no reference for this CPU family)')
    _box_bot()

    # ── Verdict ────────────────────────────────────────────────────────────
    print(f'\n{C.BOLD}{C.CYAN}╔{"═"*W}╗{C.RESET}')
    print(f'{C.BOLD}{C.CYAN}║{"  VERDICT":<{W}}║{C.RESET}')
    print(f'{C.BOLD}{C.CYAN}╚{"═"*W}╝{C.RESET}\n')
    _log('\n' + '=' * 66)
    _log('VERDICT')

    if issues:
        print(f'  {C.RED}{C.BOLD}⚠  {len(issues)} SUSPICIOUS ISSUE(S) DETECTED  ⚠{C.RESET}\n')
        for iss in issues:
            print(f'  {C.RED}•{C.RESET} {iss}')
            _log(f'  ISSUE: {iss}')
        print(f'\n  {C.YELLOW}{C.BOLD}Recommendation:{C.RESET}')
        print(f'  {C.YELLOW}Do NOT purchase this PC based on the listed specs.{C.RESET}')
        print(f'  {C.YELLOW}The hardware appears tampered with or misrepresented.{C.RESET}')
        _log('\nRecommendation: DO NOT PURCHASE — specs appear tampered.')
    else:
        print(f'  {C.GREEN}{C.BOLD}✔  ALL SPECS APPEAR LEGITIMATE{C.RESET}\n')
        print(f'  {C.GREEN}No discrepancies found between registry, SMBIOS firmware,{C.RESET}')
        print(f'  {C.GREEN}physical hardware counts, SMART data, and benchmark.{C.RESET}')
        _log('\nResult: Specs appear legitimate — no tampering detected.')

    # ── Save report ────────────────────────────────────────────────────────
    if getattr(sys, 'frozen', False):
        _base = os.path.dirname(sys.executable)
    else:
        _base = os.path.dirname(os.path.abspath(__file__))
    report_path = os.path.join(_base, f'PCSpecProbe_report_{time.strftime("%Y%m%d_%H%M%S")}.txt')
    print(f'\n  {C.DIM}{"-"*60}{C.RESET}')
    try:
        save_report(report_path)
        print(f'  {C.GREEN}Report saved -> {report_path}{C.RESET}')
    except Exception as e:
        print(f'  {C.YELLOW}Could not save report: {e}{C.RESET}')
    print(f'\n  {C.DIM}Timestamp: {ts}{C.RESET}')
    print(f'  {C.DIM}{"-"*60}{C.RESET}\n')
    input('  Press Enter to exit...')


if __name__ == '__main__':
    main()
