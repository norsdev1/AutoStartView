// Reads every place Windows starts programs, drivers and DLLs from. Only reads.
#include "win.hpp"
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <wbemidl.h>
#include <algorithm>
#include <functional>
#include <map>
#include <set>

using namespace asv;
typedef std::wstring W;

const wchar_t* CAT_NAMES[CAT_COUNT] = { L"Logon", L"Scheduled tasks", L"Services", L"Drivers", L"Explorer", L"Winlogon", L"Hijacks", L"COM", L"AppInit", L"Boot execute", L"Known DLLs", L"LSA", L"Print monitors", L"Winsock",
    L"Network", L"WMI", L"Office add-ins", L"Codecs" };

// ============================================================ registry
struct Value { W name, text; std::vector<W> list; DWORD num = 0, type = REG_NONE; Bytes raw; };
static W rootName(HKEY r) { return r == HKEY_LOCAL_MACHINE ? L"HKEY_LOCAL_MACHINE\\" : L"HKEY_USERS\\"; }

class Key {
    HKEY k = nullptr;
public:
    W path;                 // with the root's name
    uint64_t time = 0;
    LSTATUS error = 0;
    Key(HKEY root, const W& p) : path(rootName(root) + p) {
        error = RegOpenKeyExW(root, p.c_str(), 0, KEY_READ, &k);
        if (error == ERROR_ACCESS_DENIED) error = RegOpenKeyExW(root, p.c_str(), REG_OPTION_BACKUP_RESTORE, KEY_READ, &k);      // works with the backup right of an administrator
        if (error) { k = nullptr; return; }
        FILETIME f;
        if (RegQueryInfoKeyW(k, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &f) == ERROR_SUCCESS) time = uint64_t(f.dwHighDateTime) << 32 | f.dwLowDateTime;
    }
    Key(const Key&) = delete;
    ~Key() { if (k) RegCloseKey(k); }
    explicit operator bool() const { return k != nullptr; }
    static void decode(Value& v) {
        if (v.type == REG_DWORD && v.raw.size() >= 4) v.num = v.raw[0] | v.raw[1] << 8 | v.raw[2] << 16 | DWORD(v.raw[3]) << 24;
        if (v.type != REG_SZ && v.type != REG_EXPAND_SZ && v.type != REG_MULTI_SZ) return;
        v.text = utf16(v.raw.data(), v.raw.size());
        for (size_t at = 0; v.type == REG_MULTI_SZ && at < v.raw.size();) {
            W s = utf16(v.raw.data() + at, v.raw.size() - at);
            if (!s.empty()) v.list.push_back(s);
            at += (s.size() + 1) * 2;
        }
        if (v.type != REG_MULTI_SZ && !v.text.empty()) v.list.push_back(v.text);
    }
    std::vector<Value> values() const {
        std::vector<Value> out;
        std::vector<wchar_t> name(16384);
        for (DWORD i = 0; k; i++) {
            Value v; DWORD n = DWORD(name.size()), size = 0;
            LSTATUS r = RegEnumValueW(k, i, name.data(), &n, nullptr, &v.type, nullptr, &size);
            if (r == ERROR_NO_MORE_ITEMS || (r != ERROR_SUCCESS && r != ERROR_MORE_DATA)) break;
            if (size > (8 << 20)) continue;
            v.raw.resize(size); n = DWORD(name.size());
            if (RegEnumValueW(k, i, name.data(), &n, nullptr, &v.type, v.raw.data(), &size) != ERROR_SUCCESS) continue;
            v.raw.resize(size);
            v.name.assign(name.data(), n);          // may hold NULs: the registry editor cannot show such a value
            decode(v);
            out.push_back(std::move(v));
        }
        return out;
    }
    Value value(const wchar_t* name) const {
        Value v; v.name = name ? name : L""; DWORD size = 0;
        if (!k || RegQueryValueExW(k, name, nullptr, &v.type, nullptr, &size) != ERROR_SUCCESS || size > (8 << 20)) return Value();
        v.raw.resize(size);
        if (RegQueryValueExW(k, name, nullptr, &v.type, v.raw.data(), &size) != ERROR_SUCCESS) return Value();
        v.raw.resize(size);
        decode(v);
        return v;
    }
    W text(const wchar_t* name) const { return value(name).text; }
    std::vector<W> subkeys() const {
        std::vector<W> out; wchar_t n[300];
        for (DWORD i = 0, len = 300; k && RegEnumKeyExW(k, i, n, &len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS; i++, len = 300) out.push_back(W(n, len));
        return out;
    }
};
static const HKEY LM = HKEY_LOCAL_MACHINE;

// ============================================================ the scan
struct User { W sid, name, home; bool loaded = false; };
static Scan* g_out;
static std::vector<User> g_users;           // people, and the accounts of Windows itself
static W g_win, g_sys;
static const User* g_as;                    // whose %variables% are used

static W envText(const W& s) {
    if (s.find(L'%') == W::npos) return s;
    W t = s;
    if (g_as && !g_as->home.empty()) {
        const std::pair<const wchar_t*, W> V[] = { { L"%userprofile%", g_as->home }, { L"%appdata%", g_as->home + L"\\AppData\\Roaming" }, { L"%localappdata%", g_as->home + L"\\AppData\\Local" },
            { L"%temp%", g_as->home + L"\\AppData\\Local\\Temp" }, { L"%tmp%", g_as->home + L"\\AppData\\Local\\Temp" }, { L"%username%", g_as->name } };
        for (auto& v : V) for (size_t i = 0; (i = lower(t).find(v.first, i)) != W::npos; i += v.second.size()) t.replace(i, wcslen(v.first), v.second);
    }
    std::vector<wchar_t> b(32768);
    DWORD n = ExpandEnvironmentStringsW(t.c_str(), b.data(), DWORD(b.size()));
    return n && n <= b.size() ? b.data() : t;
}
static bool isFile(const W& p) {
    if (!localPath(p)) return false;
    DWORD a = GetFileAttributesW((p.size() >= MAX_PATH ? L"\\\\?\\" + p : p).c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
static Pc pc() {
    static std::vector<W> dirs;
    if (dirs.empty()) {
        dirs = { g_sys, g_win, g_sys + L"\\wbem", g_sys + L"\\WindowsPowerShell\\v1.0", g_sys + L"\\drivers" };
        W path = envText(Key(LM, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment").text(L"Path"));
        for (size_t a = 0; a < path.size();) { size_t e = std::min(path.find(L';', a), path.size()); if (e > a) dirs.push_back(path.substr(a, e - a)); a = e + 1; }
    }
    Pc p;
    p.windir = g_win; p.expand = envText; p.exists = isFile;
    p.find = [](const W& name) -> W {
        for (auto& d : dirs) for (const wchar_t* ext : { L"", L".exe", L".dll", L".com" }) if (isFile(d + L"\\" + name + ext)) return d + L"\\" + name + ext;
        if (name.find(L'\\') != W::npos) return L"";
        for (const wchar_t* ext : { L"", L".exe" }) {
            W a = envText(Key(LM, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + name + ext).text(nullptr));
            if (a.size() > 2 && a[0] == L'"') a = a.substr(1, a.size() - 2);
            if (!a.empty()) return a;
        }
        return L"";
    };
    return p;
}
static W userName(const User* u) { return u ? u->name : L"All users"; }

// A program found in the 32-bit part of the registry sees SysWOW64 where it asks for System32.
static void to32(W& p) {
    W s = lower(g_sys) + L"\\";
    if (startsWith(lower(p), s.c_str())) { W q = g_win + L"\\SysWOW64\\" + p.substr(s.size()); if (isFile(q)) p = q; }
}
static bool wow(const W& key) { return has(lower(key), L"\\wow6432node\\"); }

static Entry& add(Cat cat, const wchar_t* type, const W& name, const W& command, const W& place, uint64_t time, const User* u, bool file = false) {
    g_as = u;
    Entry e;
    e.cat = cat; e.type = type; e.name = name; e.command = command; e.place = place; e.time = time; e.user = userName(u);
    if (startsWith(place, L"HKEY_")) e.key = place;
    if (file) {                                 // the text is one file, not a command
        W p = cleanPath(envText(command), pc());
        if (p.size() > 1 && p[0] == L'"') p = p.substr(1, p.find(L'"', 1) - 1);
        if (!p.empty() && p.find(L':') == W::npos && !startsWith(p, L"\\\\")) { W f = pc().find(p); if (!f.empty()) p = f; }
        e.path = p;
    } else {
        Target t = resolve(command, pc());
        e.path = t.path; e.host = t.host; e.code = t.code; e.other = t.other;
        judgeCommand(command, e.why);
    }
    if (wow(place)) to32(e.path);
    W nul = name;
    if (nul.find(L'\0') != W::npos) {
        e.why.push_back(L"Hidden from the registry editor: the name has a NUL character in it");
        for (auto& c : e.name) if (!c) c = L'\x25A1';
    }
    judgeName(e.name, e.why);
    judgeName(e.path.substr(e.path.find_last_of(L'\\') + 1), e.why);
    g_as = nullptr;
    g_out->entries.push_back(std::move(e));
    return g_out->entries.back();
}
static void note(const W& s) { g_out->notes.push_back(s); }

// ---------- COM classes
struct Class { W name, path, key; uint64_t time = 0; bool found = false, program = false; };     // program: path is a command line
static Class classIn(HKEY root, const W& base, const W& id) {
    Class c;
    Key k(root, base + id);
    if (!k) return c;
    c.name = k.text(nullptr);
    for (const wchar_t* s : { L"\\InprocServer32", L"\\LocalServer32", L"\\InprocServer", L"\\InprocHandler32" }) {
        Key srv(root, base + id + s);
        W cmd = srv.text(nullptr);
        if (cmd.empty()) continue;
        c.found = true; c.path = cmd; c.program = s[1] == L'L'; c.key = srv.path; c.time = srv.time;
        W code = srv.text(L"CodeBase");
        if (baseName(cmd) == L"mscoree.dll" && !code.empty()) {
            if (startsWith(lower(code), L"file:///")) code = code.substr(8);
            std::replace(code.begin(), code.end(), L'/', L'\\');
            c.path = code;
        }
        break;
    }
    return c;
}
static Class classOf(const W& id, const User* u, bool w32) {
    const W sub = w32 ? L"WOW6432Node\\CLSID\\" : L"CLSID\\";
    if (u) { Class c = classIn(HKEY_USERS, u->sid + L"_Classes\\" + sub, id); if (c.found) return c; }
    Class c = classIn(LM, L"SOFTWARE\\Classes\\" + sub, id);
    if (!c.found && w32) c = classIn(LM, L"SOFTWARE\\Classes\\CLSID\\", id);
    return c;
}
static Entry& addClass(Cat cat, const wchar_t* type, const W& name, const W& id, const W& place, uint64_t time, const User* u) {
    Class c = classOf(id, u, wow(place));
    Entry& e = add(cat, type, name.empty() || (name[0] == L'{' && !c.name.empty()) ? (c.name.empty() ? id : c.name) : name, c.path, place, time, u, !c.program);
    e.more.push_back({ L"CLSID", id });
    if (!c.name.empty() && c.name != e.name) e.more.push_back({ L"Class name", c.name });
    if (!c.found) e.more.push_back({ L"Class", L"Not registered on this PC" });
    return e;
}

// ---------- Task Manager and Settings keep "disabled" next to the Run keys. What is left there without an entry was removed.
struct Approved { W root, list, name; bool on; uint64_t off; bool used; const User* u; };
static std::vector<Approved> g_approved;
static const wchar_t* APPROVED = L"\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\";
static void readApproved(HKEY root, const W& base, const User* u) {
    for (const wchar_t* list : { L"Run", L"Run32", L"StartupFolder" }) {
        Key k(root, base + APPROVED + list);
        for (auto& v : k.values()) {
            if (v.type != REG_BINARY || v.raw.size() < 12) continue;
            uint64_t t = 0;
            for (int i = 0; i < 8; i++) t |= uint64_t(v.raw[4 + i]) << 8 * i;
            g_approved.push_back({ k.path, list, v.name, !(v.raw[0] & 1), t, false, u });
        }
    }
}
static void approve(Entry& e, const wchar_t* list, const W& name, const User* u) {
    for (auto& a : g_approved)
        if (a.u == u && a.list == list && _wcsicmp(a.name.c_str(), name.c_str()) == 0) {
            a.used = true;
            if (a.on) return;
            e.life = Life::Disabled;
            wchar_t t[80]; FILETIME f = { DWORD(a.off), DWORD(a.off >> 32) }, l; SYSTEMTIME st;
            if (a.off && FileTimeToLocalFileTime(&f, &l) && FileTimeToSystemTime(&l, &st)) { swprintf(t, 80, L"%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond); e.more.push_back({ L"Disabled in Task Manager", t }); }
            return;
        }
}

// ---------- locations that are the same for the PC and for every user
template <class F> static void everywhere(const wchar_t* key, F f, bool pcToo = true, bool usersToo = true) {     // key starts after SOFTWARE\ .
    for (const wchar_t* node : { L"SOFTWARE\\", L"SOFTWARE\\WOW6432Node\\" }) {
        if (pcToo) { Key k(LM, W(node) + key); if (k) f(k, (const User*)nullptr, W(node) + key); }
        if (usersToo) for (auto& u : g_users) if (u.loaded) { Key k(HKEY_USERS, u.sid + L"\\" + node + key); if (k) f(k, &u, u.sid + L"\\" + node + key); }
    }
}
static HKEY rootOf(const User* u) { return u ? HKEY_USERS : LM; }

static void runKeys() {
    static const wchar_t* K[][2] = { { L"Run", L"Run" }, { L"RunOnce", L"RunOnce" }, { L"Policies\\Explorer\\Run", L"Policy Run" } };
    for (auto& k : K)
        everywhere((W(L"Microsoft\\Windows\\CurrentVersion\\") + k[0]).c_str(), [&](Key& key, const User* u, const W&) {
            for (auto& v : key.values()) {
                if (v.text.empty()) continue;
                Entry& e = add(CAT_LOGON, k[1], v.name.empty() ? L"(Default)" : v.name, v.text, key.path, key.time, u);
                if (W(k[1]) == L"Run") approve(e, wow(key.path) ? L"Run32" : L"Run", v.name, u);
                e.rare = W(k[1]) == L"Policy Run";
            }
        });
    for (const wchar_t* k : { L"Run", L"RunOnce" }) {
        Key key(LM, W(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion\\") + k);
        for (auto& v : key.values()) if (!v.text.empty()) add(CAT_LOGON, L"Terminal Server Run", v.name, v.text, key.path, key.time, nullptr).rare = true;
    }
    everywhere(L"Microsoft\\Windows\\CurrentVersion\\RunOnceEx", [&](Key& key, const User* u, const W& p) {
        for (auto& s : key.subkeys()) for (const wchar_t* dep : { L"", L"\\Depend" }) {
            Key k(rootOf(u), p + L"\\" + s + dep);
            for (auto& v : k.values()) if (!v.text.empty() && !v.name.empty()) add(CAT_LOGON, L"RunOnceEx", v.name, v.text.substr(0, v.text.find(L'|')), k.path, k.time, u).rare = true;
        }
    });
    everywhere(L"Microsoft\\Active Setup\\Installed Components", [&](Key& key, const User*, const W& p) {
        for (auto& s : key.subkeys()) {
            Key k(LM, p + L"\\" + s);
            W cmd = k.text(L"StubPath"), name = k.text(nullptr);
            if (cmd.empty()) continue;
            Entry& e = add(CAT_LOGON, L"Active Setup", name.empty() ? s : name, cmd, k.path, k.time, nullptr);
            Value on = k.value(L"IsInstalled");
            if (on.type == REG_DWORD && !on.num) e.life = Life::Disabled;
        }
    }, true, false);
    for (auto& u : g_users) {
        if (!u.loaded) continue;
        Key env(HKEY_USERS, u.sid + L"\\Environment"), desk(HKEY_USERS, u.sid + L"\\Control Panel\\Desktop");
        W s = env.text(L"UserInitMprLogonScript"), scr = desk.text(L"SCRNSAVE.EXE");
        if (!s.empty()) add(CAT_LOGON, L"Logon script", L"UserInitMprLogonScript", s, env.path, env.time, &u).why.push_back(L"A logon script is set in the user's environment");
        if (!scr.empty()) { Entry& e = add(CAT_LOGON, L"Screen saver", L"SCRNSAVE.EXE", scr, desk.path, desk.time, &u, true); e.rare = true; if (desk.text(L"ScreenSaveActive") == L"0") e.life = Life::Disabled; }
    }
    // Group Policy scripts: <kind>\<policy>\<script>
    for (const wchar_t* base : { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\Scripts\\", L"SOFTWARE\\Policies\\Microsoft\\Windows\\System\\Scripts\\" })
        for (const wchar_t* kind : { L"Startup", L"Shutdown", L"Logon", L"Logoff" }) {
            auto walk = [&](const User* u) {
                const W top = (u ? u->sid + L"\\" : L"") + base + kind;
                for (auto& a : Key(rootOf(u), top).subkeys()) for (auto& b : Key(rootOf(u), top + L"\\" + a).subkeys()) {
                    Key k(rootOf(u), top + L"\\" + a + L"\\" + b);
                    W s = k.text(L"Script");
                    if (!s.empty()) add(CAT_LOGON, L"Policy script", W(kind) + L" script", L"\"" + s + L"\" " + k.text(L"Parameters"), k.path, k.time, u).rare = true;
                }
            };
            walk(nullptr);
            for (auto& u : g_users) if (u.loaded) walk(&u);
        }
}

// ---------- startup folders
static void startupFile(const W& dir, const WIN32_FIND_DATAW& fd, const User* u) {
    const W full = dir + L"\\" + fd.cFileName, l = lower(fd.cFileName);
    uint64_t t = uint64_t(fd.ftLastWriteTime.dwHighDateTime) << 32 | fd.ftLastWriteTime.dwLowDateTime;
    W cmd = L"\"" + full + L"\"";
    bool lnk = l.size() > 4 && l.substr(l.size() - 4) == L".lnk", url = l.size() > 4 && l.substr(l.size() - 4) == L".url", blank = false;
    if (url) {
        wchar_t b[2048] = {};
        GetPrivateProfileStringW(L"InternetShortcut", L"URL", L"", b, 2048, full.c_str());
        cmd = b;
        if (startsWith(lower(cmd), L"file:///")) { cmd = cmd.substr(8); std::replace(cmd.begin(), cmd.end(), L'/', L'\\'); cmd = L"\"" + cmd + L"\""; }
    } else if (lnk) {
        IShellLinkW* sl = nullptr; IPersistFile* pf = nullptr;
        cmd.clear();
        if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, (void**)&sl)) && SUCCEEDED(sl->QueryInterface(IID_IPersistFile, (void**)&pf)) && SUCCEEDED(pf->Load(full.c_str(), STGM_READ | STGM_SHARE_DENY_NONE))) {
            wchar_t p[2048] = {}, a[8192] = {};
            sl->GetPath(p, 2048, nullptr, SLGP_RAWPATH); sl->GetArguments(a, 8192);
            if (p[0]) cmd = W(L"\"") + p + L"\"" + (a[0] ? L" " : L"") + a;
            blank = W(a).find(W(40, L' ')) != W::npos;
        }
        if (pf) pf->Release();
        if (sl) sl->Release();
    }
    Entry& e = add(CAT_LOGON, L"Startup folder", fd.cFileName, cmd, full, t, u);
    if (blank) e.more.push_back({ L"Shortcut", L"Its arguments are hidden behind spaces" });
    if (lnk && cmd.empty()) e.more.push_back({ L"Shortcut", L"Its target could not be read" });
    if (url && !startsWith(cmd, L"\"")) e.code = true;
    approve(e, L"StartupFolder", fd.cFileName, u);
}
static void startupFolders() {
    auto folder = [&](W dir, const User* u) {
        WIN32_FIND_DATAW fd;
        if (!localPath(dir)) return;
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) { if (GetLastError() == ERROR_ACCESS_DENIED) note(L"No access to the startup folder of " + userName(u)); return; }
        do if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && _wcsicmp(fd.cFileName, L"desktop.ini") != 0) startupFile(dir, fd, u); while (FindNextFileW(h, &fd));
        FindClose(h);
    };
    const wchar_t* shell = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
    W common = envText(Key(LM, shell).text(L"Common Startup"));
    W usual = envText(L"%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
    folder(common.empty() ? usual : common, nullptr);
    for (auto& u : g_users) {
        if (u.home.empty() || !startsWith(u.sid, L"S-1-5-21-")) continue;
        g_as = &u;
        W own = envText(u.loaded ? Key(HKEY_USERS, u.sid + L"\\" + shell).text(L"Startup") : L"");
        g_as = nullptr;
        folder(own.empty() ? u.home + L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" : own, &u);
    }
}
static void storeApps() {
    for (auto& u : g_users) {
        if (!u.loaded) continue;
        const W base = u.sid + L"_Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData";
        for (auto& app : Key(HKEY_USERS, base).subkeys()) for (auto& task : Key(HKEY_USERS, base + L"\\" + app).subkeys()) {
            Key k(HKEY_USERS, base + L"\\" + app + L"\\" + task);
            Value on = k.value(L"State");
            if (on.type != REG_DWORD || k.value(L"UserEnabledStartupOnce").type != REG_DWORD) continue;
            Entry& e = add(CAT_LOGON, L"Store app", app.substr(0, app.find(L'_')), L"", k.path, k.time, &u);
            e.command = app + L"\\" + task;
            if (on.num != 2 && on.num != 4) e.life = Life::Disabled;       // 2 on, 4 on by policy
        }
    }
}
static void removedStartups() {
    for (auto& a : g_approved) {
        if (a.used || a.name.empty()) continue;
        Entry& e = add(CAT_LOGON, a.list == L"StartupFolder" ? L"Startup folder" : L"Run", a.name, L"", a.root, a.on ? 0 : a.off, a.u);
        e.life = Life::Removed;
        e.more.push_back({ L"Trace", L"Task Manager still knows this startup entry, but the entry itself is gone" });
        if (!a.on) e.more.push_back({ L"Time", L"When it was disabled, not when it was removed" });
    }
}

// ---------- single values that normally hold one known program
static void oneValue(Cat cat, HKEY root, const User* u, const W& key, const wchar_t* value, wchar_t sep, const std::set<W>& normal, const wchar_t* reason) {
    Key k(root, key);
    Value v = k.value(value);
    std::vector<W> parts;
    for (auto& s : v.list) for (size_t a = 0; a <= s.size();) { size_t e = sep ? std::min(s.find(sep, a), s.size()) : s.size(); if (!trim(s.substr(a, e - a)).empty()) parts.push_back(trim(s.substr(a, e - a))); a = e + 1; }
    for (auto& p : parts) {
        Entry& e = add(cat, value, value, p, k.path, k.time, u);
        W full = e.host.empty() ? e.path : e.host;
        bool known = e.host.empty() && !e.code && normal.count(baseName(full)) && startsWith(lower(full), lower(g_win + L"\\").c_str());
        if (!known) e.why.push_back(reason);
    }
}
static void winlogon() {
    const W wl = L"Microsoft\\Windows NT\\CurrentVersion\\Winlogon", cv = L"Microsoft\\Windows NT\\CurrentVersion\\Windows", pol = L"Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    for (const wchar_t* node : { L"SOFTWARE\\", L"SOFTWARE\\WOW6432Node\\" }) {
        W n = node;
        oneValue(CAT_WINLOGON, LM, nullptr, n + wl, L"Userinit", L',', { L"userinit.exe" }, L"Userinit starts another program at logon (normally only userinit.exe)");
        oneValue(CAT_WINLOGON, LM, nullptr, n + wl, L"Shell", L',', { L"explorer.exe" }, L"The Windows shell is not only Explorer");
        oneValue(CAT_WINLOGON, LM, nullptr, n + wl, L"VmApplet", 0, { L"systempropertiesperformance.exe" }, L"VmApplet starts another program");
        oneValue(CAT_WINLOGON, LM, nullptr, n + pol, L"Shell", 0, {}, L"The Windows shell is replaced by a policy");
        for (const wchar_t* v : { L"Taskman", L"AppSetup", L"System" }) oneValue(CAT_WINLOGON, LM, nullptr, n + wl, v, L',', {}, L"This Winlogon value is normally empty");
        for (auto& s : Key(LM, n + wl + L"\\GPExtensions").subkeys()) {
            Key k(LM, n + wl + L"\\GPExtensions\\" + s);
            W dll = k.text(L"DllName"), name = k.text(nullptr);
            if (!dll.empty()) add(CAT_WINLOGON, L"Policy extension", name.empty() ? s : name, dll, k.path, k.time, nullptr, true).rare = true;
        }
    }
    for (auto& u : g_users) {
        if (!u.loaded) continue;
        W n = u.sid + L"\\SOFTWARE\\";
        oneValue(CAT_WINLOGON, HKEY_USERS, &u, n + wl, L"Shell", L',', {}, L"This user has an own Windows shell (normally empty)");
        oneValue(CAT_WINLOGON, HKEY_USERS, &u, n + pol, L"Shell", 0, {}, L"The Windows shell is replaced by a policy");
        for (const wchar_t* v : { L"Load", L"Run" }) oneValue(CAT_LOGON, HKEY_USERS, &u, n + cv, v, L',', {}, L"An old Windows value that is normally empty");
    }
    oneValue(CAT_WINLOGON, LM, nullptr, L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot", L"AlternateShell", 0, { L"cmd.exe" }, L"The shell of safe mode is not cmd.exe");
    oneValue(CAT_LOGON, LM, nullptr, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\Wds\\rdpwd", L"StartupPrograms", L',', { L"rdpclip.exe", L"rdpclip" }, L"Remote Desktop starts another program at logon (normally only rdpclip)");
    oneValue(CAT_LOGON, LM, nullptr, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", L"InitialProgram", 0, {}, L"Remote Desktop starts a program at logon (normally empty)");
    static const wchar_t* P[][2] = { { L"Credential Providers", L"Credential provider" }, { L"Credential Provider Filters", L"Credential filter" }, { L"PLAP Providers", L"PLAP provider" } };
    for (auto& p : P) {
        const W base = W(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\") + p[0];
        for (auto& s : Key(LM, base).subkeys()) { Key k(LM, base + L"\\" + s); addClass(CAT_WINLOGON, p[1], k.text(nullptr), s, k.path, k.time, nullptr).rare = true; }
    }
}

static void bootAndSystem() {
    const W sm = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    { Key k(LM, sm);
      for (const wchar_t* v : { L"BootExecute", L"BootExecuteNoPnpSync", L"SetupExecute", L"SetupExecuteNoPnpSync", L"PlatformExecute", L"Execute" })
          for (auto& s : k.value(v).list) {
              W cmd = trim(s);
              if (startsWith(lower(cmd), L"autocheck ")) cmd = trim(cmd.substr(10));
              Entry& e = add(CAT_BOOT, v, v, cmd, k.path, k.time, nullptr);
              e.command = s; e.rare = true;
          } }
    { Key k(LM, L"SYSTEM\\Setup"); W c = k.text(L"CmdLine"); if (!c.empty()) add(CAT_BOOT, L"Setup command", L"CmdLine", c, k.path, k.time, nullptr).rare = true; }
    { Key k(LM, L"SYSTEM\\CurrentControlSet\\Control\\BootVerificationProgram"); W c = k.text(L"ImagePath"); if (!c.empty()) add(CAT_BOOT, L"Boot verification", L"ImagePath", c, k.path, k.time, nullptr).rare = true; }
    { Key k(LM, L"SYSTEM\\CurrentControlSet\\Control"); W c = k.text(L"ServiceControlManagerExtension"); if (!c.empty()) add(CAT_BOOT, L"Service manager extension", L"ServiceControlManagerExtension", c, k.path, k.time, nullptr, true).rare = true; }

    { Key k(LM, sm + L"\\KnownDLLs"); std::set<W> seen;
      for (auto& v : k.values()) if (!v.text.empty() && !startsWith(lower(v.name), L"dlldirectory") && seen.insert(lower(v.text)).second) add(CAT_KNOWN, L"Known DLL", v.name, g_sys + L"\\" + v.text, k.path, k.time, nullptr, true).rare = true; }
    { Key k(LM, sm + L"\\AppCertDlls"); for (auto& v : k.values()) if (!v.text.empty()) { Entry& e = add(CAT_APPINIT, L"AppCertDlls", v.name, v.text, k.path, k.time, nullptr, true); e.why.push_back(L"A DLL that is loaded into every program that starts another one"); } }
    everywhere(L"Microsoft\\Windows NT\\CurrentVersion\\Windows", [&](Key& k, const User*, const W&) {
        W all = k.text(L"AppInit_DLLs"), one;
        bool on = k.value(L"LoadAppInit_DLLs").num != 0;
        for (wchar_t c : all + L",") {              // a list with commas or spaces between the names
            if (c != L',' && c != L' ') { one += c; continue; }
            if (!one.empty()) { Entry& e = add(CAT_APPINIT, L"AppInit_DLLs", baseName(one), one, k.path, k.time, nullptr, true); if (!on) e.life = Life::Disabled; else e.why.push_back(L"A DLL that is loaded into every program with a window"); }
            one.clear();
        }
    }, true, false);

    const W lsa = L"SYSTEM\\CurrentControlSet\\Control\\Lsa";
    for (const W& key : { lsa, lsa + L"\\OSConfig" }) { Key k(LM, key);
      for (const wchar_t* v : { L"Authentication Packages", L"Notification Packages", L"Security Packages" }) for (auto& s : k.value(v).list) if (trim(s) != L"\"\"" && !trim(s).empty()) add(CAT_LSA, v, s, s, k.path, k.time, nullptr, true).rare = true; }
    { Key k(LM, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders"); W s = k.text(L"SecurityProviders");
      for (size_t a = 0; a < s.size();) { size_t e = std::min(s.find(L',', a), s.size()); W d = trim(s.substr(a, e - a)); if (!d.empty()) add(CAT_LSA, L"Security provider", d, d, k.path, k.time, nullptr, true).rare = true; a = e + 1; } }

    const W pr = L"SYSTEM\\CurrentControlSet\\Control\\Print\\";
    for (auto& s : Key(LM, pr + L"Monitors").subkeys()) { Key k(LM, pr + L"Monitors\\" + s); W d = k.text(L"Driver"); if (!d.empty()) add(CAT_PRINT, L"Print monitor", s, d, k.path, k.time, nullptr, true).rare = true; }
    for (auto& s : Key(LM, pr + L"Providers").subkeys()) { Key k(LM, pr + L"Providers\\" + s); W d = k.text(L"Name"); if (!d.empty()) add(CAT_PRINT, L"Print provider", s, d, k.path, k.time, nullptr, true).rare = true; }

    const W ws = L"SYSTEM\\CurrentControlSet\\Services\\WinSock2\\Parameters\\";
    for (const wchar_t* c : { L"Protocol_Catalog9\\Catalog_Entries", L"Protocol_Catalog9\\Catalog_Entries64", L"NameSpace_Catalog5\\Catalog_Entries", L"NameSpace_Catalog5\\Catalog_Entries64" }) {
        bool ns = c[0] == L'N', x86 = c[wcslen(c) - 1] != L'4';
        for (auto& s : Key(LM, ws + c).subkeys()) {
            Key k(LM, ws + c + L"\\" + s);
            W path, name = k.text(L"DisplayString");
            if (ns) path = k.text(L"LibraryPath");
            else {
                Bytes b = k.value(L"PackedCatalogItem").raw;            // a path of 260 ANSI characters, then WSAPROTOCOL_INFOW with the name at its end
                for (size_t i = 0; i < b.size() && i < 260 && b[i]; i++) path += wchar_t(b[i]);
                if (b.size() >= 888) name = utf16(b.data() + 376, 512);
            }
            if (path.empty()) continue;
            Entry& e = add(CAT_WINSOCK, ns ? L"Name provider" : L"Protocol provider", name.empty() ? s : name, path, k.path, k.time, nullptr, true);
            if (x86) to32(e.path);
            e.rare = true;
            if (ns && k.value(L"Enabled").type == REG_DWORD && !k.value(L"Enabled").num) e.life = Life::Disabled;
        }
    }
    W order = Key(LM, L"SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order").text(L"ProviderOrder");
    for (size_t a = 0; a < order.size();) {
        size_t e = std::min(order.find(L',', a), order.size()); W n = trim(order.substr(a, e - a)); a = e + 1;
        Key k(LM, L"SYSTEM\\CurrentControlSet\\Services\\" + n + L"\\NetworkProvider");
        W d = k.text(L"ProviderPath");
        if (!d.empty()) add(CAT_NETWORK, L"Network provider", n, d, k.path, k.time, nullptr, true).rare = true;
    }
    everywhere(L"Microsoft\\NetSh", [&](Key& k, const User*, const W&) {
        for (auto& v : k.values()) if (!v.text.empty()) add(CAT_NETWORK, L"Netsh helper", v.name, v.text, k.path, k.time, nullptr, true).rare = true;
    }, true, false);
    const W tp = L"SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders";
    for (auto& s : Key(LM, tp).subkeys()) {
        Key k(LM, tp + L"\\" + s);
        W d = k.text(L"DllName");
        if (d.empty()) continue;
        Entry& e = add(CAT_NETWORK, L"Time provider", s, d, k.path, k.time, nullptr, true); e.rare = true;
        if (!k.value(L"Enabled").num) e.life = Life::Disabled;
    }
    everywhere(L"Microsoft\\Windows NT\\CurrentVersion\\Drivers32", [&](Key& k, const User* u, const W&) {
        for (auto& v : k.values()) if (!v.text.empty()) add(CAT_CODECS, L"Codec", v.name, v.text, k.path, k.time, u, true);
    });
}

// ---------- programs that are started instead of, or together with, others
static void hijacks() {
    everywhere(L"Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", [&](Key& key, const User*, const W& p) {
        for (auto& s : key.subkeys()) {
            std::vector<W> paths = { p + L"\\" + s };
            for (auto& f : Key(LM, paths[0]).subkeys()) paths.push_back(paths[0] + L"\\" + f);      // rules for one full path
            for (auto& one : paths) {
                Key k(LM, one);
                W dbg = k.text(L"Debugger"), ver = k.text(L"VerifierDlls");
                if (!dbg.empty()) add(CAT_HIJACKS, L"Debugger", s, dbg, k.path, k.time, nullptr).why.push_back(L"Runs instead of " + s + L" every time it is started");
                for (size_t a = 0; a < ver.size();) {
                    size_t e = std::min(ver.find(L' ', a), ver.size());
                    if (e > a) add(CAT_HIJACKS, L"Verifier DLL", s, ver.substr(a, e - a), k.path, k.time, nullptr, true).why.push_back(L"This DLL is loaded into " + s);
                    a = e + 1;
                }
            }
        }
    }, true, false);
    everywhere(L"Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit", [&](Key& key, const User*, const W& p) {
        for (auto& s : key.subkeys()) { Key k(LM, p + L"\\" + s); W m = k.text(L"MonitorProcess"); if (!m.empty()) add(CAT_HIJACKS, L"Exit monitor", s, m, k.path, k.time, nullptr).why.push_back(L"Runs every time " + s + L" ends"); }
    }, true, false);
    everywhere(L"Microsoft\\Command Processor", [&](Key& k, const User* u, const W&) {
        W a = k.text(L"AutoRun"); if (!a.empty()) add(CAT_HIJACKS, L"cmd AutoRun", L"AutoRun", a, k.path, k.time, u).why.push_back(L"Runs every time cmd.exe starts");
    });
    everywhere(L"Microsoft\\Windows NT\\CurrentVersion\\AeDebug", [&](Key& k, const User*, const W&) {
        W a = k.text(L"Debugger"); if (a.empty()) return;
        Entry& e = add(CAT_HIJACKS, L"Crash debugger", L"AeDebug", a, k.path, k.time, nullptr); e.rare = true;
        if (k.text(L"Auto") != L"1") e.life = Life::Disabled;
    }, true, false);
    static const wchar_t* A[][3] = { { L".exe", L"exefile", L"\"%1\" %*" }, { L".com", L"comfile", L"\"%1\" %*" }, { L".bat", L"batfile", L"\"%1\" %*" }, { L".cmd", L"cmdfile", L"\"%1\" %*" }, { L".pif", L"piffile", L"\"%1\" %*" }, { L".scr", L"scrfile", L"\"%1\" /S" } };
    auto classes = [&](const User* u) {
        const W base = u ? u->sid + L"_Classes\\" : W(L"SOFTWARE\\Classes\\");
        for (auto& a : A) {
            Key ext(rootOf(u), base + a[0]);
            W to = ext.text(nullptr);
            if (!to.empty() && lower(to) != a[1]) { Entry& e = add(CAT_HIJACKS, L"File type", a[0], L"", ext.path, ext.time, u); e.command = to; e.why.push_back(W(L"Files that end in ") + a[0] + L" were given to another program class: " + to); }
            for (const wchar_t* verb : { L"\\shell\\open\\command", L"\\shell\\runas\\command" }) {
                Key k(rootOf(u), base + a[1] + verb);
                W c = k.text(nullptr);
                if (!c.empty() && c != a[2] && !startsWith(lower(c), L"%systemroot%\\system32\\cmd.exe /c \"%1\" %*")) add(CAT_HIJACKS, L"File type", a[1], c, k.path, k.time, u).why.push_back(W(L"Runs every time a file that ends in ") + a[0] + L" is opened");
            }
        }
        if (u) for (const wchar_t* c : { L"ms-settings", L"mscfile", L"Folder", L"AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2" }) {     // these let a program get administrator rights without asking
            Key k(HKEY_USERS, base + c + L"\\shell\\open\\command");
            W cmd = k.text(nullptr);
            if (!cmd.empty()) add(CAT_HIJACKS, L"File type", c, cmd, k.path, k.time, u).why.push_back(L"A known way to get administrator rights without asking the user");
        }
    };
    classes(nullptr);
    for (auto& u : g_users) if (u.loaded) classes(&u);
    // PowerShell profiles run every time PowerShell starts
    auto profile = [&](const W& f, const User* u) {
        WIN32_FILE_ATTRIBUTE_DATA d;
        if (isFile(f) && GetFileAttributesExW(f.c_str(), GetFileExInfoStandard, &d)) add(CAT_HIJACKS, L"PowerShell profile", f.substr(f.rfind(L'\\') + 1), f, f, uint64_t(d.ftLastWriteTime.dwHighDateTime) << 32 | d.ftLastWriteTime.dwLowDateTime, u, true);
    };
    for (const wchar_t* n : { L"profile.ps1", L"Microsoft.PowerShell_profile.ps1" }) {
        profile(g_sys + L"\\WindowsPowerShell\\v1.0\\" + n, nullptr);
        profile(g_win + L"\\SysWOW64\\WindowsPowerShell\\v1.0\\" + n, nullptr);
        profile(envText(L"%ProgramFiles%\\PowerShell\\7\\") + n, nullptr);
        for (auto& u : g_users) if (!u.home.empty()) for (const wchar_t* d : { L"\\Documents\\WindowsPowerShell\\", L"\\Documents\\PowerShell\\", L"\\OneDrive\\Documents\\WindowsPowerShell\\", L"\\OneDrive\\Belgeler\\WindowsPowerShell\\" }) profile(u.home + d + n, &u);
    }
}

// ---------- DLLs that Explorer loads
static void explorer() {
    const W ex = L"Microsoft\\Windows\\CurrentVersion\\Explorer\\";
    auto subs = [&](const W& key, const wchar_t* type, const wchar_t* value) {          // every subkey is a handler; its class is in a value or in its name
        everywhere(key.c_str(), [&](Key& k, const User* u, const W& p) {
            for (auto& s : k.subkeys()) {
                Key h(rootOf(u), p + L"\\" + s);
                W id = trim(h.text(value));
                if (id.empty() || id[0] != L'{') id = trim(s);
                if (id[0] == L'{') addClass(CAT_EXPLORER, type, trim(s), id, h.path, h.time, u);
            }
        });
    };
    subs(ex + L"ShellIconOverlayIdentifiers", L"Icon overlay", nullptr);
    subs(ex + L"Browser Helper Objects", L"Browser helper", nullptr);
    subs(ex + L"ShellServiceObjects", L"Shell service", nullptr);
    everywhere((ex + L"ShellExecuteHooks").c_str(), [&](Key& k, const User* u, const W&) { for (auto& v : k.values()) if (!v.name.empty() && v.name[0] == L'{') addClass(CAT_EXPLORER, L"Execute hook", v.text, v.name, k.path, k.time, u).rare = true; });
    everywhere(L"Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad", [&](Key& k, const User* u, const W&) { for (auto& v : k.values()) if (!v.text.empty() && v.text[0] == L'{') addClass(CAT_EXPLORER, L"Shell service", v.name, v.text, k.path, k.time, u).rare = true; });

    static const wchar_t* H[][2] = { { L"ContextMenuHandlers", L"Context menu" }, { L"PropertySheetHandlers", L"Property sheet" }, { L"DragDropHandlers", L"Drag and drop" }, { L"CopyHookHandlers", L"Copy hook" } };
    auto classes = [&](HKEY root, const W& base, const User* u) {
        for (const wchar_t* t : { L"*", L"AllFilesystemObjects", L"Directory", L"Directory\\Background", L"Folder", L"Drive", L"DesktopBackground", L"LibraryFolder", L"exefile", L"lnkfile" }) for (auto& h : H) {
            const W p = base + t + L"\\shellex\\" + h[0];
            for (auto& s : Key(root, p).subkeys()) {
                Key k(root, p + L"\\" + s);
                W id = trim(k.text(nullptr));
                if (id.empty() || id[0] != L'{') id = trim(s);
                if (id[0] == L'{') addClass(CAT_EXPLORER, h[1], s, id, k.path, k.time, u).more.push_back({ L"Used for", t });
            }
        }
        for (const wchar_t* pr : { L"Filter", L"Handler" }) for (auto& s : Key(root, base + L"PROTOCOLS\\" + pr).subkeys()) {
            Key k(root, base + L"PROTOCOLS\\" + pr + L"\\" + s);
            W id = trim(k.text(L"CLSID"));
            if (!id.empty()) addClass(CAT_EXPLORER, pr[0] == L'F' ? L"Protocol filter" : L"Protocol handler", s, id, k.path, k.time, u);
        }
    };
    classes(LM, L"SOFTWARE\\Classes\\", nullptr);
    classes(LM, L"SOFTWARE\\Classes\\WOW6432Node\\", nullptr);
    for (auto& u : g_users) if (u.loaded) classes(HKEY_USERS, u.sid + L"_Classes\\", &u);
}

static void comHijacks() {
    for (const wchar_t* sub : { L"CLSID", L"WOW6432Node\\CLSID" }) {
        const W base = W(L"SOFTWARE\\Classes\\") + sub;
        for (auto& u : g_users) {
            if (!u.loaded) continue;
            const W own = u.sid + L"_Classes\\" + sub;
            for (auto& id : Key(HKEY_USERS, own).subkeys()) {
                Class c = classIn(HKEY_USERS, own + L"\\", id);
                if (!c.found) continue;
                Class m = classIn(LM, base + L"\\", id);
                Entry& e = add(CAT_COM, L"User COM class", c.name.empty() ? (m.name.empty() ? id : m.name) : c.name, c.path, c.key, c.time, &u, !c.program);
                e.more.push_back({ L"CLSID", id });
                if (!m.found) continue;
                e.more.push_back({ L"File for all users", m.path });
                W theirs = m.program ? resolve(m.path, pc()).path : cleanPath(envText(m.path), pc());
                if (lower(e.path) != lower(theirs)) e.why.push_back(L"COM hijack: this user's class replaces the one of the PC");
            }
        }
        // the PC has thousands of classes: only those that load a file any user can change
        for (auto& id : Key(LM, base).subkeys()) {
            Class c = classIn(LM, base + L"\\", id);
            W l = lower(c.path);
            if (!c.found || !(has(l, L"\\users\\") || has(l, L"\\appdata\\") || has(l, L"%appdata%") || has(l, L"%localappdata%") || has(l, L"\\temp\\") || has(l, L"scrobj.dll"))) continue;
            add(CAT_COM, L"COM class", c.name.empty() ? id : c.name, c.path, c.key, c.time, nullptr, !c.program).more.push_back({ L"CLSID", id });
        }
    }
}
static void office() {
    for (const wchar_t* app : { L"Access", L"Excel", L"Outlook", L"PowerPoint", L"Word", L"Onenote", L"Project", L"Publisher", L"Visio" })
        everywhere((W(L"Microsoft\\Office\\") + app + L"\\Addins").c_str(), [&](Key& key, const User* u, const W& p) {
            for (auto& s : key.subkeys()) {
                Key k(rootOf(u), p + L"\\" + s);
                W man = k.text(L"Manifest"), name = k.text(L"FriendlyName");
                if (startsWith(lower(man), L"file:///")) man = man.substr(8, man.find(L'|') == W::npos ? W::npos : man.find(L'|') - 8);
                std::replace(man.begin(), man.end(), L'/', L'\\');
                W id;
                if (u) id = Key(HKEY_USERS, u->sid + L"_Classes\\" + s + L"\\CLSID").text(nullptr);
                if (id.empty()) id = Key(LM, L"SOFTWARE\\Classes\\" + s + L"\\CLSID").text(nullptr);
                Entry& e = man.empty() && !id.empty() ? addClass(CAT_OFFICE, app, name.empty() ? s : name, id, k.path, k.time, u) : add(CAT_OFFICE, app, name.empty() ? s : name, man, k.path, k.time, u, true);
                Value on = k.value(L"LoadBehavior");
                if (on.type == REG_DWORD && !(on.num & 1)) e.life = Life::Disabled;
            }
        });
}

// ---------- services and drivers
static std::set<W> g_services;              // every name in the registry
static W shownName(const W& s) {            // "@file.dll,-100" -> the text
    if (s.empty() || s[0] != L'@') return s;
    wchar_t b[1024] = {};
    return SUCCEEDED(SHLoadIndirectString(s.c_str(), b, 1024, nullptr)) && b[0] ? b : L"";
}
static void services() {
    std::map<W, DWORD> running;
    if (SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)) {
        DWORD need = 0, n = 0, more = 0;
        std::vector<BYTE> b(256 << 10);           // the most Windows accepts
        while (EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL, b.data(), DWORD(b.size()), &need, &n, &more, nullptr) || GetLastError() == ERROR_MORE_DATA) {
            auto* s = (ENUM_SERVICE_STATUS_PROCESSW*)b.data();
            for (DWORD i = 0; i < n; i++) running[lower(s[i].lpServiceName)] = s[i].ServiceStatusProcess.dwCurrentState;
            if (!more || !n) break;
        }
        CloseServiceHandle(m);
    } else note(L"The service manager could not be asked which services run");
    const W base = L"SYSTEM\\CurrentControlSet\\Services";
    Key all(LM, base);
    if (!all) { note(L"The list of services could not be read"); return; }
    for (auto& n : all.subkeys()) {
        g_services.insert(lower(n));
        Key k(LM, base + L"\\" + n);
        if (n.find(L'\0') != W::npos) { add(CAT_SERVICES, L"Service", n, L"", rootName(LM) + base, 0, nullptr); continue; }      // cannot be opened by name; add() says why it is odd
        if (!k) {
            if (k.error == ERROR_ACCESS_DENIED) { Entry& e = add(CAT_SERVICES, L"Service", n, L"", rootName(LM) + base + L"\\" + n, 0, nullptr); e.why.push_back(L"This key cannot be read, even by an administrator: its permissions were changed"); }
            continue;
        }
        Value type = k.value(L"Type"), start = k.value(L"Start");
        W image = k.text(L"ImagePath");
        if (type.type != REG_DWORD) continue;                      // only settings, not a service
        bool driver = (type.num & 0x0B) != 0;
        if (type.num & 0x80) {                                      // the copy of a service for one logon: name_1a2b3
            W t = n.substr(0, n.rfind(L'_'));
            if (t != n && Key(LM, base + L"\\" + t).text(L"ImagePath") == image) continue;
        }
        Key par(LM, base + L"\\" + n + L"\\Parameters");
        W dll = par.text(L"ServiceDll"), cmd = image;
        if (dll.empty()) dll = k.text(L"ServiceDll");
        if (cmd.empty() && driver) cmd = g_sys + L"\\drivers\\" + n + L".sys";
        if (cmd.empty()) continue;
        Entry& e = add(driver ? CAT_DRIVERS : CAT_SERVICES, driver ? L"Driver" : L"Service", n, cmd, k.path, std::max(k.time, dll.empty() ? 0 : par.time), nullptr, driver);
        e.command = image;
        const bool host = !driver && baseName(e.path) == L"svchost.exe" && inSystem(e.path, g_win);
        if (host && !dll.empty()) { e.host = e.path; e.path = cleanPath(envText(dll), pc()); }
        else if (host && par.error == ERROR_ACCESS_DENIED) e.why.push_back(L"The DLL of this service cannot be read: the permissions of its key were changed");
        static const wchar_t* S[] = { L"Boot", L"System", L"Automatic", L"Manual", L"Disabled" };
        W how = start.type != REG_DWORD ? L"Not set" : start.num < 5 ? S[start.num] : L"Invalid";
        if (start.num == 2 && k.value(L"DelayedAutostart").num) how += L" (delayed)";
        if (Key(LM, base + L"\\" + n + L"\\TriggerInfo")) how += L" (also started by Windows events)";
        W shown = shownName(k.text(L"DisplayName")), about = shownName(k.text(L"Description")), acc = k.text(L"ObjectName");
        if (!shown.empty()) e.more.push_back({ L"Display name", shown });
        if (!about.empty()) e.more.push_back({ L"Description", about });
        e.more.push_back({ L"Start", how });
        auto r = running.find(lower(n));
        if (r != running.end()) e.more.push_back({ L"Now", r->second == SERVICE_RUNNING ? (driver ? L"Loaded" : L"Running") : (driver ? L"Not loaded" : L"Stopped") });
        e.user = acc.empty() || driver ? L"System" : acc;
        if (start.type == REG_DWORD && start.num == 4) e.life = Life::Disabled;
        if (driver && start.type != REG_DWORD) e.why.push_back(L"Incomplete driver key: programs that load a driver without installing it leave this behind");
        W boot = k.text(L"FailureCommand");
        if (!boot.empty()) { W kp = k.path; uint64_t t = k.time; add(CAT_SERVICES, L"Failure command", n, boot, kp, t, nullptr).why.push_back(L"Runs when this service fails"); }
    }
    for (auto& r : running) if (!g_services.count(r.first)) {
        if (r.first.find(L'_') != W::npos && g_services.count(r.first.substr(0, r.first.rfind(L'_')))) continue;
        Entry& e = add(CAT_SERVICES, L"Service", r.first, L"", L"Service manager", 0, nullptr);
        e.why.push_back(L"Windows knows this service, but its registry key is gone");
    }
}

// ---------- scheduled tasks
static W readText(const W& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    DWORD n = GetFileSize(h, nullptr), got = 0;
    std::string b(n < (4 << 20) ? n : 0, 0);
    if (b.empty() || !ReadFile(h, &b[0], DWORD(b.size()), &got, nullptr)) got = 0;
    CloseHandle(h);
    b.resize(got);
    if (got > 1 && (uint8_t)b[0] == 0xFF && (uint8_t)b[1] == 0xFE) return W((const wchar_t*)(b.data() + 2), (got - 2) / 2);
    return widen(b);
}
static std::map<W, W> g_tree;               // lower path -> path of every task Windows shows
struct Node { W path; bool noSecurity, noIndex; };
static std::map<W, Node> g_nodes;           // lower id -> where it is in the tree
static const wchar_t* CACHE = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\";
static void walkTree(const W& path, int depth) {
    if (depth > 32) return;
    for (auto& s : Key(LM, CACHE + (L"Tree" + path)).subkeys()) {
        const W p = path + L"\\" + s;
        Key k(LM, CACHE + (L"Tree" + p));
        W id = k.text(L"Id");
        if (!id.empty()) {
            Value sd = k.value(L"SD"), ix = k.value(L"Index");
            g_tree[lower(p)] = p;
            g_nodes[lower(id)] = { p, sd.type == REG_NONE && sd.raw.empty(), ix.type == REG_DWORD && ix.num == 0 };
        }
        walkTree(p, depth + 1);
    }
}
static void addTask(const W& path, const TaskFile& f, const std::vector<Action>& acts, uint64_t time, const W& place, const std::vector<W>& why, const std::vector<std::pair<W, W>>& more, Life life) {
    if (path.empty()) return;
    std::vector<Action> list = acts;
    if (list.empty()) list.push_back(Action());
    for (auto& a : list) {
        const User* u = nullptr;
        for (auto& x : g_users) if (!f.user.empty() && (x.sid == f.user || _wcsicmp(x.name.c_str(), f.user.substr(f.user.rfind(L'\\') + 1).c_str()) == 0)) u = &x;
        Entry* e;
        W name = path.substr(path.rfind(L'\\') + 1);
        if (a.kind == Action::Com) e = &addClass(CAT_TASKS, L"Task", name, a.clsid, place, time, u);
        else {
            W cmd = trim(a.command);
            if (!cmd.empty() && cmd[0] != L'"' && a.kind == Action::Exec) cmd = L"\"" + cmd + L"\"";
            e = &add(CAT_TASKS, L"Task", name, a.kind == Action::Exec ? cmd + (a.args.empty() ? L"" : L" " + a.args) : L"", place, time, u);
            if (a.kind != Action::Exec) e->command = a.kind == Action::Mail ? L"Sends an e-mail" : L"Shows a message";
        }
        e->life = life;
        e->user = f.user.empty() ? L"-" : accountName(f.user);
        e->more.insert(e->more.begin(), { L"Task path", path });
        if (!f.triggers.empty()) e->more.push_back({ L"Runs", f.triggers });
        if (f.highest) e->more.push_back({ L"Rights", L"Highest" });
        if (!f.author.empty() && f.author[0] != L'$') e->more.push_back({ L"Author (not proven)", f.author });
        if (!f.description.empty() && f.description[0] != L'$') e->more.push_back({ L"Description", f.description });
        for (auto& m : more) e->more.push_back(m);
        for (auto& w : why) e->why.push_back(w);
        if (f.hidden) e->more.push_back({ L"Hidden", L"The task is marked as hidden" });
    }
}
static W timeText(uint64_t t) {
    FILETIME f = { DWORD(t), DWORD(t >> 32) }; SYSTEMTIME s, l; wchar_t b[40];
    if (!t || !FileTimeToSystemTime(&f, &s) || !SystemTimeToTzSpecificLocalTime(nullptr, &s, &l)) return L"Never";
    swprintf(b, 40, L"%04u-%02u-%02u %02u:%02u:%02u", l.wYear, l.wMonth, l.wDay, l.wHour, l.wMinute, l.wSecond);
    return b;
}
static void taskFolder(const W& path, int depth) {      // task files that Windows does not know any more
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((g_sys + L"\\Tasks" + path + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        W n = fd.cFileName;
        if (n == L"." || n == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (depth < 32 && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) taskFolder(path + L"\\" + n, depth + 1); continue; }
        if (g_tree.count(lower(path + L"\\" + n))) continue;
        bool known = false;
        for (auto& t : g_nodes) known = known || lower(t.second.path) == lower(path + L"\\" + n);
        W file = g_sys + L"\\Tasks" + path + L"\\" + n, x = readText(file);
        if (known || !has(x, L"<Task")) continue;
        TaskFile f = parseTaskFile(x);
        addTask(path + L"\\" + n, f, f.actions, uint64_t(fd.ftLastWriteTime.dwHighDateTime) << 32 | fd.ftLastWriteTime.dwLowDateTime, file, {}, { { L"Trace", L"The task file is still there, but Windows does not know the task any more" } }, Life::Removed);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
static W bare(W s) { s.erase(std::remove(s.begin(), s.end(), L'"'), s.end()); return trim(s); }
static void tasks() {
    g_tree.clear(); g_nodes.clear();
    walkTree(L"", 0);
    Key all(LM, CACHE + W(L"Tasks"));
    if (!all) { note(L"The scheduled tasks could not be read"); return; }
    for (auto& id : all.subkeys()) {
        Key k(LM, CACHE + (L"Tasks\\" + id));
        W path = k.text(L"Path");
        std::vector<W> why; std::vector<std::pair<W, W>> more;
        auto node = g_nodes.find(lower(id));
        if (node == g_nodes.end()) {
            if (path.empty()) continue;
            bool other = g_tree.count(lower(path)) != 0;
            g_nodes[lower(id)] = { path, false, false };
            why.push_back(other ? L"Second task with the same path: the Task Scheduler only shows the other one" : L"Hidden task: it is missing from the list the Task Scheduler shows");
        } else {
            if (path.empty()) path = node->second.path;
            if (node->second.noSecurity) why.push_back(L"Hidden task: its security data was removed, so the Task Scheduler does not show it");
            if (node->second.noIndex) why.push_back(L"Hidden task: its index was set to 0, so the Task Scheduler does not show it");
        }
        W file = g_sys + L"\\Tasks" + path, x = readText(file);
        TaskFile f = parseTaskFile(x);
        uint64_t time = 0, made = 0, ran = 0;
        Bytes d = k.value(L"DynamicInfo").raw;
        for (int i = 0; i < 8 && d.size() >= 20; i++) { made |= uint64_t(d[4 + i]) << 8 * i; ran |= uint64_t(d[12 + i]) << 8 * i; }
        WIN32_FILE_ATTRIBUTE_DATA ad;
        if (GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &ad)) time = uint64_t(ad.ftLastWriteTime.dwHighDateTime) << 32 | ad.ftLastWriteTime.dwLowDateTime;
        else if (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND) why.push_back(L"The file of this task was deleted, but Windows still runs the task");
        std::vector<Action> acts;
        Bytes raw = k.value(L"Actions").raw;
        if (!parseActions(raw, acts) && acts.empty()) acts = f.actions;
        else if (!x.empty()) for (auto& a : acts) if (a.kind == Action::Exec && !a.command.empty() && !has(lower(f.text), lower(bare(a.command)).c_str())) { why.push_back(L"What this task runs is not what its file says: it was changed in the registry"); break; }
        if (made) more.push_back({ L"Created", timeText(made) });
        more.push_back({ L"Last run", timeText(ran) });
        if (f.author.empty()) f.author = k.text(L"Author");
        addTask(path, f, acts, time ? time : made, k.path, why, more, f.enabled ? Life::Enabled : Life::Disabled);
    }
    taskFolder(L"", 0);
}

// ---------- WMI
static void wmi() {
    IWbemLocator* loc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (void**)&loc))) { note(L"WMI is not available"); return; }
    for (const wchar_t* ns : { L"ROOT\\subscription", L"ROOT\\default" }) {
        IWbemServices* svc = nullptr;
        BSTR n = SysAllocString(ns);
        HRESULT hr = loc->ConnectServer(n, nullptr, nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &svc);
        SysFreeString(n);
        if (FAILED(hr)) { note(W(L"WMI could not be read: ") + ns); continue; }
        CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        auto query = [&](const wchar_t* text, const std::function<void(const std::function<W(const wchar_t*)>&)>& f) {
            IEnumWbemClassObject* en = nullptr;
            BSTR lang = SysAllocString(L"WQL"), q = SysAllocString(text);
            if (SUCCEEDED(svc->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en))) {
                CoSetProxyBlanket(en, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
                IWbemClassObject* o = nullptr; ULONG got = 0;
                HRESULT r;
                while ((r = en->Next(8000, 1, &o, &got)) == WBEM_S_NO_ERROR && got) {
                    f([&](const wchar_t* p) { VARIANT v; VariantInit(&v); W s; if (SUCCEEDED(o->Get(p, 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) s = v.bstrVal; VariantClear(&v); return s; });
                    o->Release();
                }
                if (r == WBEM_S_TIMEDOUT) note(L"WMI did not answer in time");
                en->Release();
            }
            SysFreeString(lang); SysFreeString(q);
        };
        std::map<W, W> filters; std::vector<std::pair<W, W>> binds;
        query(L"SELECT * FROM __EventFilter", [&](auto& get) { filters[lower(get(L"Name"))] = get(L"Query"); });
        query(L"SELECT * FROM __FilterToConsumerBinding", [&](auto& get) { binds.push_back({ lower(get(L"Consumer")), lower(get(L"Filter")) }); });
        auto consumer = [&](const W& name, const W& cmd, bool file, bool code) {
            Entry& e = add(CAT_WMI, L"WMI event", name, cmd, W(ns), 0, nullptr, file);
            e.code = e.code || code; e.user = L"System"; e.life = Life::Disabled;
            for (auto& b : binds) if (has(b.first, (L"\"" + lower(name) + L"\"").c_str())) {
                e.life = Life::Enabled;
                for (auto& f : filters) if (has(b.second, (L"\"" + f.first + L"\"").c_str())) e.more.push_back({ L"Runs on", f.second });
            }
            if (e.life == Life::Disabled) e.more.push_back({ L"Runs on", L"Nothing: no event is connected to it" });
            e.why.push_back(L"A WMI event that runs a program or a script");
        };
        query(L"SELECT * FROM CommandLineEventConsumer", [&](auto& get) {
            W exe = get(L"ExecutablePath"), cmd = get(L"CommandLineTemplate");
            consumer(get(L"Name"), exe.empty() ? cmd : cmd.empty() ? L"\"" + exe + L"\"" : has(lower(cmd), lower(exe).c_str()) ? cmd : L"\"" + exe + L"\" " + cmd, false, false);
        });
        query(L"SELECT * FROM ActiveScriptEventConsumer", [&](auto& get) {
            W f = get(L"ScriptFileName"), t = get(L"ScriptText");
            consumer(get(L"Name"), f, true, f.empty());
            if (f.empty()) g_out->entries.back().command = t.substr(0, 4000);
        });
        svc->Release();
    }
    loc->Release();
}

// ---------- traces of what is gone, from the event logs
static void removedFromLogs() {
    std::vector<Event> ev;
    if (!readEvents(L"System", L"*[System[Provider[@Name='Service Control Manager'] and (EventID=7045)]]", ev)) note(L"The System event log could not be read");
    std::set<W> seen, updated;                          // updated: programs that make a new service for every version
    auto version = [&](const W& s) { W t = lower(noVersion(s)); if (t != lower(s)) updated.insert(t); };
    for (auto& e : g_out->entries) if (e.cat == CAT_SERVICES || e.cat == CAT_DRIVERS) { version(e.name); for (auto& m : e.more) if (m.first == L"Display name") version(m.second); }
    for (auto& x : ev) {
        if (x.data.size() < 2 || x.data[0].empty()) continue;
        W n = lower(x.data[0]);                          // the event has the display name when there is one
        const W plain = lower(noVersion(x.data[0]));
        bool there = g_services.count(n) != 0 || (plain != n && updated.count(plain));
        for (auto& e : g_out->entries) if (!there && (e.cat == CAT_SERVICES || e.cat == CAT_DRIVERS)) for (auto& m : e.more) if (m.first == L"Display name" && _wcsicmp(m.second.c_str(), x.data[0].c_str()) == 0) there = true;
        if (there || !seen.insert(plain + L"|" + lower(noVersion(x.data[1]))).second) continue;
        W img = lower(x.data[1]);
        if (startsWith(n, L"mpksl") && has(img, L"\\microsoft\\windows defender\\definition updates\\")) continue;      // Defender adds and removes this driver all the time
        bool driver = has(img, L".sys");
        Entry& e = add(driver ? CAT_DRIVERS : CAT_SERVICES, driver ? L"Driver" : L"Service", x.data[0], x.data[1], L"Event log System, event 7045", x.time, nullptr, driver);
        e.life = Life::Removed;
        if (!x.user.empty()) e.user = x.user;
        e.more.push_back({ L"Trace", L"It was installed at this time, but it is not on this PC any more" });
    }
    ev.clear();
    readEvents(L"Microsoft-Windows-TaskScheduler/Operational", L"*[System[(EventID=141)]]", ev);      // off by default, so no note when it is empty
    seen.clear();
    for (auto& x : ev) {
        if (x.data.empty() || x.data[0].empty() || g_tree.count(lower(x.data[0])) || !seen.insert(lower(x.data[0])).second) continue;
        Entry& e = add(CAT_TASKS, L"Task", x.data[0].substr(x.data[0].rfind(L'\\') + 1), L"", L"Event log TaskScheduler/Operational, event 141", x.time, nullptr);
        e.life = Life::Removed;
        e.more.push_back({ L"Task path", x.data[0] });
        if (x.data.size() > 1) e.user = x.data[1];
        e.more.push_back({ L"Trace", L"The task was deleted at this time" });
    }
}

static void readUsers() {
    g_users.clear();
    std::set<W> loaded;
    { HKEY k = HKEY_USERS; wchar_t n[300]; for (DWORD i = 0, len = 300; RegEnumKeyExW(k, i, n, &len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS; i++, len = 300) loaded.insert(n); }
    const W list = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    W away;
    for (auto& sid : Key(LM, list).subkeys()) {
        User u; u.sid = sid; u.home = envText(Key(LM, list + L"\\" + sid).text(L"ProfileImagePath"));
        u.name = accountName(sid);
        if (u.name == sid && !u.home.empty()) u.name = u.home.substr(u.home.rfind(L'\\') + 1);
        u.loaded = loaded.erase(sid) != 0;
        if (!u.loaded && startsWith(sid, L"S-1-5-21-")) away += (away.empty() ? L"" : L", ") + u.name;
        g_users.push_back(u);
    }
    for (auto& sid : loaded) if (sid != L".DEFAULT" && !has(lower(sid), L"_classes")) { User u; u.sid = sid; u.name = accountName(sid); u.loaded = true; g_users.push_back(u); }      // .DEFAULT is S-1-5-18
    if (!away.empty()) note(L"Not logged on, only the startup folder was read: " + away);
}
static void privilege(const wchar_t* name) {
    HANDLE t; TOKEN_PRIVILEGES p = {}; p.PrivilegeCount = 1; p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    if (LookupPrivilegeValueW(nullptr, name, &p.Privileges[0].Luid)) AdjustTokenPrivileges(t, FALSE, &p, sizeof p, nullptr, nullptr);
    CloseHandle(t);
}

void scanPC(Scan& out) {
    g_out = &out;
    wchar_t w[MAX_PATH] = L"C:\\Windows";
    GetSystemWindowsDirectoryW(w, MAX_PATH);
    g_win = w; g_sys = g_win + L"\\System32";
    privilege(L"SeBackupPrivilege");
    HRESULT co = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    readUsers();
    g_approved.clear(); g_services.clear();
    readApproved(LM, L"SOFTWARE", nullptr);
    for (auto& u : g_users) if (u.loaded) readApproved(HKEY_USERS, u.sid + L"\\SOFTWARE", &u);
    static const struct { void (*f)(); const wchar_t* what; } PARTS[] = { { runKeys, L"Logon" }, { startupFolders, L"Startup folders" }, { storeApps, L"Store apps" }, { removedStartups, L"Removed startup entries" }, { winlogon, L"Winlogon" },
        { bootAndSystem, L"Boot and system" }, { hijacks, L"Hijacks" }, { explorer, L"Explorer" }, { comHijacks, L"COM" }, { office, L"Office" }, { services, L"Services" }, { tasks, L"Scheduled tasks" }, { wmi, L"WMI" }, { removedFromLogs, L"Event logs" } };
    for (auto& p : PARTS) try { p.f(); } catch (...) { note(W(p.what) + L" could not be read completely"); }       // one broken place must not hide the others
    // some 32-bit keys are only another name for the 64-bit ones: the same entry with the same time is shown once
    std::set<W> seen;
    auto id = [](const Entry& e) { return std::to_wstring(e.cat) + L"|" + std::to_wstring(e.time) + L"|" + e.type + L"|" + e.name + L"|" + e.command + L"|" + e.user; };
    for (auto& e : out.entries) if (!e.key.empty() && !wow(e.key)) seen.insert(id(e));
    out.entries.erase(std::remove_if(out.entries.begin(), out.entries.end(), [&](const Entry& e) { 
        bool dead = (e.cat == CAT_EXPLORER || e.cat == CAT_WINLOGON) && e.path.empty() && !e.code && e.why.empty();        // points to a class that does not exist: loads nothing
        return dead || (wow(e.key) && e.cat != CAT_COM && seen.count(id(e))); }), out.entries.end());
    if (SUCCEEDED(co)) CoUninitialize();
}

void judgeFile(Entry& e, const FileCheck& f) {
    bool here = f.state == State::OnDisk && !f.signature.empty() && f.signature != L"No access";
    if (!f.microsoft) judgePlace(e.path, g_win, e.why);
    if (!here) return;
    if (f.signature == L"Invalid") e.why.push_back(L"The digital signature is not valid: the file was changed or its certificate is not trusted");
    bool unsignd = f.signature == L"Unsigned";
    if (unsignd && e.cat == CAT_DRIVERS) e.why.push_back(L"The driver is not signed");
    if (unsignd && has(lower(f.company), L"microsoft")) e.why.push_back(L"The file says it is from Microsoft, but it is not signed");
    if (!f.microsoft && windowsName(e.path)) e.why.push_back(L"The file is named like a program of Windows, but it is not signed by Microsoft");
    if (e.rare && !f.microsoft && (f.signature != L"Signed" || e.cat == CAT_LSA || e.cat == CAT_BOOT)) e.why.push_back(L"Not from Microsoft, in a place that normal programs seldom use");
}
