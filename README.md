# AutoStartView

**English** · [Türkçe](README.tr.md)

AutoStartView shows everything Windows starts by itself: startup programs, scheduled tasks, services, drivers and many less known places. For each entry it checks the file and its digital signature, and says why an entry deserves a closer look. It also shows entries that were **removed** but left a trace. It is a general Windows tool that also works for manual PC checks in FiveM and other games.

made by Nors

## Use
Run `build\AutoStartView.exe`. Windows asks for administrator rights, because some places can only be read with them. It needs Windows 10 or 11, 64-bit, and nothing else. It does not change, disable or delete any entry. (**Open in registry editor** only tells the registry editor which key to open.)

## What it reads
| Group | Places |
|---|---|
| Logon | Run and RunOnce keys, startup folders, Store apps, Active Setup, policy and logon scripts, screen saver |
| Scheduled tasks | Every task, also those hidden from the Task Scheduler |
| Services, Drivers | All of them, with the DLL of svchost services |
| Explorer | Icon overlays, context menus, property sheets, protocol handlers, browser helpers |
| Winlogon | Userinit, Shell, credential providers, policy extensions |
| Hijacks | Debuggers of other programs (IFEO), exit monitors, cmd AutoRun, file types, PowerShell profiles |
| COM | COM classes of each user, and those of the PC that load a file from a user folder |
| Others | AppInit, Boot execute, Known DLLs, LSA, Print monitors, Winsock, Network (providers, netsh helpers, time providers), WMI events, Office add-ins, Codecs |

For commands such as `rundll32`, `cmd /c`, `powershell -File` or `wscript`, it finds and checks the file that really runs. A program that only has the name of a Windows one is checked itself. Users who are not logged on are named in the bottom line; only their startup folder can be read.

## Filters
Filters that are on combine.

| Filter | Shows |
|---|---|
| Hide Microsoft | On at the start. Hides files that are really signed by Microsoft, unless they run extra code, open another file or have a reason to look closer |
| Suspicious | Entries with a reason to look closer; their names are orange and the details say why |
| Unsigned | Files without a valid digital signature |
| On disk / Not on disk | Is the file still at its path? |
| Disabled | Entries that are turned off |
| Removed | Entries that are gone but left a trace: startup programs Task Manager still knows, services and drivers in the event log, deleted tasks |
| Since logon | Entries added or changed since the last logon |

The search box looks in names, types, groups, paths, commands, signers, users and details: `driver`, `scheduled tasks` or `com class` shows one kind.

**Changed** is the time of the registry key or file. Entries in the same key share its time.

## Autostart Bypass
The **Autostart Bypass** button looks for hidden scheduled tasks, removed entries, commands that remove entries (PowerShell history and Run window), cleared event logs, a turned off driver signature check, and a stopped Task Scheduler or Event Log service. For removed services and drivers, the time is when they were installed; anti-cheats add and remove their driver by themselves. FAIL is a clear sign, WARN means "look closer". Normal programs also cause some of these, so none of them is proof by itself.

## Controls
- Right-click an entry for its details, to copy, or to open its folder, registry key or properties. **View on VirusTotal** opens the page of the file's SHA256; the file is not uploaded.
- Click a column header to sort. Drag the line between two headers to resize a column.
- Keys: F5 refresh · Ctrl+F search · Ctrl+C copy the selected entry · Enter details · arrows, PgUp, PgDn, Home, End move · Esc close.

If it ever stops unexpectedly, it writes `AutoStartView-error.txt` next to the exe.

## Build
It uses no third-party libraries, only Windows itself. With MinGW-w64, run `build.bat` (Windows) or `./build_mingw.sh` (Linux). `src/core` holds the parts that need no Windows, checked by `tests/selftest.cpp`; `src/win` reads the PC and draws the window.
