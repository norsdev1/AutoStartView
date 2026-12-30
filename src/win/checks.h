// "Autostart Bypass" checks: signs that autostart entries were hidden or removed, or that Windows was kept from recording them.
#pragma once
#include "common.h"

struct Check { int status = 0; std::wstring name, result, detail; };   // status: 0 OK, 1 FAIL, 2 WARN
struct ListFacts { std::vector<std::wstring> hidden, removed; };       // from the loaded list, newest first
static const wchar_t* TWEAK_NOTE = L"\nTweak, cleaning and debloat programs also do this, so it is not proof by itself.";

static bool RegDword(const wchar_t* key, const wchar_t* val, DWORD& out) {
    DWORD sz = sizeof(out);
    return RegGetValueW(HKEY_LOCAL_MACHINE, key, val, RRF_RT_REG_DWORD, nullptr, &out, &sz) == ERROR_SUCCESS;
}
static std::wstring RegText(HKEY root, const std::wstring& key, const wchar_t* val) {
    wchar_t b[2048]; DWORD sz = sizeof(b);
    return RegGetValueW(root, key.c_str(), val, RRF_RT_REG_SZ, nullptr, b, &sz) == ERROR_SUCCESS ? b : L"";
}

static std::wstring Lines(const std::vector<std::wstring>& v) { std::wstring s; for (auto& x : v) s += L"    " + x + L"\n"; return s; }

static Check HiddenCheck(const ListFacts& f) {
    Check c; c.name = L"Hidden scheduled tasks";
    c.status = f.hidden.empty() ? 0 : 1; c.result = f.hidden.empty() ? L"None" : Fmt(L"%zu found", f.hidden.size());
    c.detail = f.hidden.empty() ? L"The Task Scheduler shows every task that Windows runs." : L"Windows runs these tasks, but the Task Scheduler does not show them:\n" + Lines(f.hidden);
    return c;
}
static Check RemovedCheck(const ListFacts& f) {
    Check c; c.name = L"Removed entries";
    c.status = f.removed.empty() ? 0 : 2; c.result = f.removed.empty() ? L"None" : Fmt(L"%zu found", f.removed.size());
    c.detail = f.removed.empty() ? L"No trace of a removed startup program, service, driver or task." : L"These were on this PC and are gone now. Uninstalling a program also causes this, and anti-cheats\nadd and remove their driver by themselves. For services and drivers the time is when they were installed,\nfor startup programs when they were disabled. The Removed filter shows them in the list.\n" + Lines(f.removed);
    return c;
}

static Check ServiceCheck(const wchar_t* name, const wchar_t* title, const wchar_t* why) {
    Check c; c.name = title; c.status = 2; c.result = L"Could not check";
    DWORD start = 0, state = 0;
    const std::wstring key = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + name;
    if (!RegDword(key.c_str(), L"Start", start)) { c.status = 1; c.result = L"Service is missing"; c.detail = why; return c; }
    if (SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE s = OpenServiceW(m, name, SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS st{};
            if (QueryServiceStatus(s, &st)) state = st.dwCurrentState;
            CloseServiceHandle(s);
        }
        CloseServiceHandle(m);
    }
    bool off = start == SERVICE_DISABLED, running = state == SERVICE_RUNNING;
    c.detail = std::wstring(L"Service ") + name + (off ? L": disabled" : L": enabled") + (running ? L", running" : state ? L", not running" : L"");
    if (off || state) { c.status = running && !off ? 0 : 1; c.result = off ? L"Disabled" : running ? L"Running" : L"Not running"; }
    if (c.status == 1) c.detail += std::wstring(L"\n\n") + why + TWEAK_NOTE;
    return c;
}

static Check LogsCheck() {
    Check c; c.name = L"Event logs cleared";
    std::vector<Event> ev;
    bool sys = readEvents(L"System", L"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104)]]", ev);
    size_t n = ev.size();
    for (auto& e : ev) c.detail += FmtTime(e.time) + L"   Log cleared" + (e.user.empty() ? L"" : L" by " + e.user) + L"\n";
    ev.clear();
    bool sec = readEvents(L"Security", L"*[System[(EventID=1102)]]", ev);
    n += ev.size();
    for (auto& e : ev) c.detail += FmtTime(e.time) + L"   Security log cleared\n";
    c.status = n ? 2 : sys ? 0 : 2; c.result = n ? Fmt(L"%zu times", n) : sys ? L"No" : L"Could not check";
    if (!n) c.detail = sys ? L"No event says that a log was cleared." : L"The System log could not be read.";
    else c.detail += L"\nInstalled services and drivers are recorded in the System log. What was in it before is lost.";
    if (!sec) c.detail += L"\nThe Security log could not be read.";
    return c;
}

static std::wstring HistoryText(const std::wstring& file) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER size{}; GetFileSizeEx(h, &size);
    std::string s((size_t)std::min<LONGLONG>(size.QuadPart, 16 << 20), 0);
    DWORD got = 0;
    if (s.empty() || !ReadFile(h, &s[0], (DWORD)s.size(), &got, nullptr)) got = 0;
    CloseHandle(h);
    s.resize(got);
    return widen(s);
}
static bool RemovesEntry(const std::wstring& line) {
    std::wstring l = Lower(line);
    auto has = [&](const wchar_t* w) { return l.find(w) != std::wstring::npos; };
    if (has(L"unregister-scheduledtask") || has(L"disable-scheduledtask") || has(L"remove-service ") || has(L"wevtutil cl") || has(L"clear-eventlog")) return true;
    if (has(L"schtasks") && (has(L"/delete") || has(L"/disable"))) return true;
    if ((has(L"sc delete ") || has(L"sc.exe delete ") || has(L"sc.exe sdset ") || has(L"sc sdset "))) return true;
    bool place = has(L"currentversion\\run") || has(L"startupapproved") || has(L"taskcache") || has(L"\\winlogon") || has(L"image file execution options") || has(L"currentcontrolset\\services\\") || has(L"start menu\\programs\\startup") || has(L"shell:startup");
    if (!place) return false;
    for (const wchar_t* w : { L"reg delete", L"reg.exe delete", L"remove-item", L"clear-item", L"del ", L"rm ", L"ri " }) if (has(w)) return true;
    return false;
}
static Check CommandCheck() {
    Check c; c.name = L"Remove command used";
    int found = 0, read = 0;
    const std::wstring list = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, list.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) { c.status = 2; c.result = L"Could not check"; c.detail = L"The user list could not be read."; return c; }
    wchar_t sid[256]; DWORD len = 256;
    for (DWORD i = 0; RegEnumKeyExW(k, i, sid, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_NO_MORE_ITEMS; i++, len = 256) {
        std::wstring home = RegText(HKEY_LOCAL_MACHINE, list + L"\\" + sid, L"ProfileImagePath"), user = home.substr(home.find_last_of(L'\\') + 1);
        if (home.empty()) continue;
        std::wstring dir = home + L"\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\";
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((dir + L"*_history.txt").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                read++;
                for (auto& l : SplitLines(HistoryText(dir + fd.cFileName))) if (RemovesEntry(l)) { found++; c.detail += user + L", PowerShell:\n    " + l + L"\n"; }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        const std::wstring run = std::wstring(sid) + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU";       // only for users who are logged on
        std::wstring order = RegText(HKEY_USERS, run, L"MRUList");
        for (wchar_t v : order) {
            const wchar_t name[] = { v, 0 };
            std::wstring l = RegText(HKEY_USERS, run, name);
            if (l.size() > 2 && l.compare(l.size() - 2, 2, L"\\1") == 0) l.resize(l.size() - 2);
            if (RemovesEntry(l)) { found++; c.detail += user + L", Run window:\n    " + l + L"\n"; }
        }
    }
    RegCloseKey(k);
    c.status = found ? 2 : 0; c.result = found ? Fmt(L"%d found", found) : L"Not found";
    if (found) c.detail = L"These commands remove, disable or hide autostart entries. Look at what each one is for:\n" + c.detail;
    else c.detail = Fmt(L"No command that removes or disables autostart entries in the PowerShell history (files: %d) and the Run window.\nCommands typed in cmd are not saved by Windows, so they cannot be seen here.", read);
    return c;
}

// Unsigned drivers can only be started when one of these is on.
static Check DriverCheck() {
    Check c; c.name = L"Driver signature check";
    struct { ULONG size, options; } info = { 8, 0 };
    typedef LONG(WINAPI * Query)(ULONG, void*, ULONG, ULONG*);
    auto q = (Query)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    if (!q || q(103, &info, sizeof info, nullptr) != 0) { c.status = 2; c.result = L"Could not check"; c.detail = L"Windows did not answer."; return c; }
    bool on = info.options & 1, test = info.options & 2, debug = info.options & 0x80;
    c.status = !on || test ? 1 : debug ? 2 : 0;
    c.result = !on ? L"Turned off" : test ? L"Test mode is on" : debug ? L"Debug mode is on" : L"On";
    c.detail = c.status ? L"Windows was started in a way that lets it load drivers without a normal signature.\nDriver developers use this, but so do cheats with an own driver." : L"Windows only loads drivers with a valid signature.";
    return c;
}

static std::vector<Check> RunChecks(const ListFacts& f) {
    return { HiddenCheck(f), RemovedCheck(f), CommandCheck(), LogsCheck(), DriverCheck(),
        ServiceCheck(L"Schedule", L"Task Scheduler service", L"Without this service no scheduled task runs."),
        ServiceCheck(L"EventLog", L"Event Log service", L"Without this service Windows does not record installed services and drivers.") };
}
