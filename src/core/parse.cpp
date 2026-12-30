#include "parse.hpp"
#include <cwchar>

namespace asv {
Str lower(Str s) { for (auto& c : s) if (c >= L'A' && c <= L'Z') c += 32; return s; }
Str trim(const Str& s) {
    size_t a = s.find_first_not_of(L" \t\r\n");
    return a == Str::npos ? L"" : s.substr(a, s.find_last_not_of(L" \t\r\n") - a + 1);
}
Str baseName(const Str& p) { size_t i = p.find_last_of(L"\\/"); return lower(i == Str::npos ? p : p.substr(i + 1)); }
bool has(const Str& t, const wchar_t* part) { return t.find(part) != Str::npos; }
bool startsWith(const Str& t, const wchar_t* start) { return t.compare(0, wcslen(start), start) == 0; }
Str noVersion(const Str& s) {
    Str o;
    for (size_t i = 0; i < s.size();) {
        size_t e = i; int dots = 0;
        while (e < s.size() && ((s[e] >= L'0' && s[e] <= L'9') || (s[e] == L'.' && e > i && s[e - 1] != L'.'))) dots += s[e++] == L'.';
        if (e > i && s[e - 1] == L'.') { e--; dots--; }
        if (e == i) { o += s[i++]; continue; }
        if (dots < 2) o += s.substr(i, e - i);
        i = e;
    }
    return o;
}
Str utf16(const uint8_t* p, size_t bytes) {
    Str s;
    for (size_t i = 0; i + 1 < bytes; i += 2) { wchar_t c = wchar_t(p[i] | p[i + 1] << 8); if (!c) break; s += c; }
    return s;
}
static bool endsWith(const Str& t, const wchar_t* e) { size_t n = wcslen(e); return t.size() >= n && t.compare(t.size() - n, n, e) == 0; }

// ============================================================ commands
Str cleanPath(const Str& given, const Pc& pc) {
    Str p = trim(given);
    for (const wchar_t* pre : { L"\\??\\", L"\\\\?\\", L"\\\\.\\" }) if (startsWith(p, pre)) { p = p.substr(4); break; }
    Str l = lower(p);
    if (startsWith(l, L"\\systemroot\\")) return pc.windir + p.substr(11);
    if (startsWith(l, L"systemroot\\")) return pc.windir + p.substr(10);
    if (startsWith(l, L"system32\\") || startsWith(l, L"syswow64\\")) return pc.windir + L"\\" + p;
    if (startsWith(l, L"\\windows\\") || startsWith(l, L"\\program files")) return pc.windir.substr(0, 2) + p;
    return p;
}

// Takes the first argument off s.
static Str takeArg(Str& s) {
    s = trim(s);
    if (s.empty()) return L"";
    size_t e = s[0] == L'"' ? s.find(L'"', 1) : s.find_first_of(L" \t");
    Str a = s[0] == L'"' ? s.substr(1, e == Str::npos ? e : e - 1) : s.substr(0, e);
    s = e == Str::npos ? L"" : trim(s.substr(e + (s[0] == L'"')));
    return a;
}

// Takes the program off s. Without quotes, a path with spaces is tried the way Windows does it: the shortest first.
static Str takeProgram(Str& s, const Pc& pc) {
    s = cleanPath(s, pc);
    if (s.empty()) return L"";
    if (s[0] == L'"') return takeArg(s);
    if (s.size() > 2 && s[1] == L':') {
        for (size_t i = s.find_first_of(L" ,", 3);; i = s.find_first_of(L" ,", i + 1)) {
            Str c = s.substr(0, i);
            bool plain = pc.exists(c);
            if (plain || pc.exists(c + L".exe")) { s = i == Str::npos ? L"" : s.substr(i); return plain ? c : c + L".exe"; }
            if (i == Str::npos) break;
        }
        Str l = lower(s);                       // the file is gone: end the path after an extension that can run
        size_t best = Str::npos;
        for (const wchar_t* ext : { L".exe", L".dll", L".sys", L".scr", L".com", L".bat", L".cmd", L".vbs", L".vbe", L".js", L".ps1", L".cpl", L".ocx", L".hta", L".jar", L".lnk", L".msc" })
            for (size_t i = l.find(ext); i != Str::npos; i = l.find(ext, i + 1)) {
                size_t e = i + wcslen(ext);
                if (e == l.size() || wcschr(L" ,\"", l[e])) { if (best == Str::npos || e < best) best = e; break; }
            }
        if (best != Str::npos) { Str c = s.substr(0, best); s = s.substr(best); return c; }
    }
    return takeArg(s);
}

static Str locate(Str p, const Pc& pc) {
    p = cleanPath(p, pc);
    if (p.empty() || p.find(L':') != Str::npos || startsWith(p, L"\\\\")) return p;
    Str f = pc.find(p);
    return f.empty() ? p : f;
}
static bool webOrScript(const Str& a) {
    Str l = lower(a);
    return has(l, L"http:") || has(l, L"https:") || startsWith(l, L"javascript:") || startsWith(l, L"vbscript:");
}

bool inSystem(const Str& path, const Str& windir) {
    Str l = lower(path), w = lower(windir);
    l.resize(l.rfind(L'\\') == Str::npos ? 0 : l.rfind(L'\\'));
    for (const wchar_t* d : { L"\\system32", L"\\syswow64" }) if (l == w + d || l == w + d + L"\\windowspowershell\\v1.0") return true;
    return false;
}
static bool namesOther(const Str& args, const Str& windir) {
    Str l = lower(args), w = lower(windir) + L"\\";
    for (size_t i = l.find(L":\\"); i != Str::npos; i = l.find(L":\\", i + 1)) if (i == 0 || l.compare(i - 1, w.size(), w) != 0) return true;
    return has(l, L"http:") || has(l, L"https:") || has(l, L"\\\\");
}

static Target resolveAt(Str s, const Pc& pc, int depth) {
    Target t;
    Str prog = takeProgram(s, pc);
    if (prog.empty()) return t;
    t.path = locate(prog, pc);
    Str b = baseName(t.path);
    if (endsWith(b, L".exe")) b.resize(b.size() - 4);
    if (s.empty()) return t;
    t.other = namesOther(s, pc.windir);
    // a program that only has the name of a Windows one is shown itself, not what it claims to run
    bool windows = inSystem(t.path, pc.windir);
    for (const wchar_t* n : { L"rundll32", L"cmd", L"powershell", L"powershell_ise", L"wscript", L"cscript", L"mshta", L"regsvr32", L"conhost", L"pcalua" }) if (b == n && !windows) return t;
    if (depth > 4) { t.other = true; return t; }
    Target in;
    auto file = [&](const Str& a) { if (webOrScript(a)) in.code = true; else in.path = locate(a, pc); };
    auto nested = [&](const Str& cmd) { in = resolveAt(cmd, pc, depth + 1); };

    if (b == L"rundll32") {
        Str rest = trim(s), dll;
        if (rest[0] == L'"') dll = takeArg(rest);
        else dll = trim(rest.substr(0, rest.find(L',')));
        if (!webOrScript(dll) && !pc.exists(cleanPath(dll, pc)) && dll.find(L' ') != Str::npos && dll.find(L'\\') == Str::npos) dll = dll.substr(0, dll.find(L' '));
        if (!dll.empty() && baseName(dll).find(L'.') == Str::npos) dll += L".dll";
        file(dll);
    } else if (b == L"cmd") {
        Str l = lower(s);
        size_t i = 0;
        while ((i = l.find(L'/', i)) != Str::npos && i + 1 < l.size() && l[i + 1] != L'c' && l[i + 1] != L'k' && l[i + 1] != L'r') i++;
        if (i == Str::npos || i + 2 > l.size()) return t;
        Str rest = trim(s.substr(i + 2));
        if (rest.size() > 1 && rest[0] == L'"' && rest.back() == L'"' && (rest[1] == L'"' || rest.find(L'"', 1) == rest.size() - 1)) rest = rest.substr(1, rest.size() - 2);
        if (startsWith(lower(rest), L"start ")) {
            rest = trim(rest.substr(6));
            if (rest[0] == L'"') { Str r = rest; takeArg(r); if (!r.empty()) rest = r; }     // the window title
            while (!rest.empty() && rest[0] == L'/') { Str r = rest; takeArg(r); rest = r; }
        }
        nested(rest);
        if (in.host.empty() && !pc.exists(in.path) && in.path.find(L':') == Str::npos) { in.path.clear(); in.code = true; }      // echo, del, reg...
        for (const wchar_t* op : { L"&", L"|" }) if (rest.find(op) != Str::npos) in.code = true;                                 // more than one command
    } else if (b == L"powershell" || b == L"pwsh" || b == L"powershell_ise") {
        Str rest = s;
        while (!rest.empty()) {
            Str a = takeArg(rest), l = lower(a);
            if (!l.empty() && l[0] == L'/') l[0] = L'-';
            if (startsWith(l, L"-f")) { in.path = locate(takeArg(rest), pc); break; }
            if (startsWith(l, L"-c") || startsWith(l, L"-e")) { if (startsWith(l, L"-ex") || startsWith(l, L"-ep")) { takeArg(rest); continue; } in.code = true; break; }
            if (startsWith(l, L"-w") || startsWith(l, L"-v") || startsWith(l, L"-in") || startsWith(l, L"-out") || startsWith(l, L"-ps")) { takeArg(rest); continue; }
            if (!l.empty() && l[0] == L'-') continue;
            if (endsWith(l, L".ps1") && a.find(L' ') == Str::npos) in.path = locate(a, pc); else in.code = true;
            break;
        }
    } else if (b == L"wscript" || b == L"cscript" || b == L"mshta" || b == L"regsvr32" || b == L"python" || b == L"pythonw" || b == L"py" || b == L"node" || b == L"autohotkey") {
        Str rest = s;
        while (!rest.empty()) {
            if (b == L"mshta" && webOrScript(rest)) { in.code = true; break; }
            Str a = takeArg(rest);
            if (b == L"regsvr32" && webOrScript(a)) { in.code = true; break; }
            if ((b[0] == L'p') && a == L"-c") { in.code = true; break; }
            if (!a.empty() && (a[0] == L'/' || a[0] == L'-')) continue;
            file(a); break;
        }
    } else if (b == L"java" || b == L"javaw") {
        for (Str rest = s; !rest.empty();) if (lower(takeArg(rest)) == L"-jar") { file(takeArg(rest)); break; }
    } else if (b == L"conhost" || b == L"pcalua") {
        Str rest = s;
        while (!rest.empty() && (rest[0] == L'-' || rest[0] == L'/')) { Str r = rest; takeArg(r); rest = r; }
        if (!rest.empty()) nested(rest);
    } else return t;

    if (in.path.empty() && !in.code) return t;
    Target out;
    out.host = t.path;
    out.path = in.path;
    out.code = in.code;
    out.other = t.other || in.other || !windows;
    if (!in.host.empty()) out.host += L" > " + in.host;
    return out;
}
Target resolve(const Str& command, const Pc& pc) { return resolveAt(pc.expand(command), pc, 0); }

// ============================================================ scheduled tasks
Str guidText(const uint8_t* p) {
    wchar_t t[40];
    swprintf(t, 40, L"{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}", p[3], p[2], p[1], p[0], p[5], p[4], p[7], p[6], p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
    return t;
}
bool parseActions(const Bytes& b, std::vector<Action>& out) {
    size_t at = 0;
    bool ok = true;
    auto num = [&](int n) { uint32_t v = 0; if (b.size() - at < size_t(n)) { ok = false; at = b.size(); return v; } for (int i = 0; i < n; i++) v |= uint32_t(b[at + i]) << 8 * i; at += n; return v; };
    auto text = [&] { uint32_t n = num(4); if (!ok || n > b.size() - at) { ok = false; at = b.size(); return Str(); } Str s = utf16(b.data() + at, n); at += n; return s; };
    uint32_t version = num(2);
    if (!ok || version < 1 || version > 3) return false;
    if (version > 1) text();                                    // the account it runs as
    while (ok && at < b.size()) {
        uint32_t magic = num(2);
        text();                                                 // id of the action
        Action a;
        if (magic == 0x6666) {
            a.command = text(); a.args = text(); text();
            if (version == 3) num(2);
        } else if (magic == 0x7777) {
            a.kind = Action::Com;
            if (!ok || b.size() - at < 16) return false;
            a.clsid = guidText(b.data() + at); at += 16;
            a.args = text();
        } else if (magic == 0x8888) { a.kind = Action::Mail; if (ok) out.push_back(a); return ok; }      // old kinds, always the last thing worth reading
        else if (magic == 0x9999) { a.kind = Action::Message; a.command = text(); a.args = text(); }
        else return false;
        if (ok) out.push_back(a);
    }
    return ok;
}

static Str unescape(const Str& s) {
    static const struct { const wchar_t* from; wchar_t to; } T[] = { { L"&lt;", L'<' }, { L"&gt;", L'>' }, { L"&quot;", L'"' }, { L"&apos;", L'\'' }, { L"&amp;", L'&' } };
    Str o;
    for (size_t i = 0; i < s.size();) {
        bool done = false;
        if (s[i] == L'&') for (auto& t : T) if (s.compare(i, wcslen(t.from), t.from) == 0) { o += t.to; i += wcslen(t.from); done = true; break; }
        if (!done) o += s[i++];
    }
    return o;
}
static Str inner(const Str& x, const Str& tag, size_t* from = nullptr) {
    for (size_t i = from ? *from : 0; (i = x.find(L"<" + tag, i)) != Str::npos; i++) {
        wchar_t c = i + tag.size() + 1 < x.size() ? x[i + tag.size() + 1] : 0;
        if (c != L'>' && c != L' ' && c != L'/') continue;
        size_t a = x.find(L'>', i);
        if (a == Str::npos) break;
        if (x[a - 1] == L'/') { if (from) *from = a; return L""; }
        size_t e = x.find(L"</" + tag + L">", a);
        if (e == Str::npos) break;
        if (from) *from = e;
        return x.substr(a + 1, e - a - 1);
    }
    if (from) *from = Str::npos;
    return L"";
}
TaskFile parseTaskFile(const Str& x) {
    TaskFile t;
    t.text = unescape(x);
    Str set = inner(x, L"Settings"), who = inner(x, L"Principals");
    t.enabled = lower(trim(inner(set, L"Enabled"))) != L"false";
    t.hidden = lower(trim(inner(set, L"Hidden"))) == L"true";
    t.highest = trim(inner(who, L"RunLevel")) == L"HighestAvailable";
    t.user = trim(inner(who, L"UserId"));
    if (t.user.empty()) t.user = trim(inner(who, L"GroupId"));
    t.author = unescape(trim(inner(x, L"Author")));
    t.description = unescape(trim(inner(x, L"Description")));
    static const wchar_t* T[][2] = { { L"BootTrigger", L"At startup" }, { L"LogonTrigger", L"At logon" }, { L"TimeTrigger", L"At a set time" }, { L"CalendarTrigger", L"On a schedule" }, { L"IdleTrigger", L"When the PC is idle" },
        { L"EventTrigger", L"On an event" }, { L"RegistrationTrigger", L"When created" }, { L"SessionStateChangeTrigger", L"On session change" }, { L"WnfStateChangeTrigger", L"On a Windows state change" } };
    Str trig = inner(x, L"Triggers");
    for (auto& k : T) if (has(trig, (Str(L"<") + k[0]).c_str())) t.triggers += (t.triggers.empty() ? L"" : L", ") + Str(k[1]);
    Str act = inner(x, L"Actions");
    for (size_t at = 0;;) {
        Str e = inner(act, L"Exec", &at);
        if (at == Str::npos) break;
        Action a; a.command = unescape(trim(inner(e, L"Command"))); a.args = unescape(trim(inner(e, L"Arguments")));
        t.actions.push_back(a);
    }
    for (size_t at = 0;;) {
        Str e = inner(act, L"ComHandler", &at);
        if (at == Str::npos) break;
        Action a; a.kind = Action::Com; a.clsid = trim(inner(e, L"ClassId"));
        t.actions.push_back(a);
    }
    return t;
}

// ============================================================ rules
void judgeCommand(const Str& command, std::vector<Str>& why) {
    Str l = lower(command);
    bool ps = has(l, L"powershell") || has(l, L"pwsh");
    if (ps) {
        bool enc = false, hid = false;
        for (size_t i = l.find(L" -"); i != Str::npos; i = l.find(L" -", i + 1)) {
            Str opt = l.substr(i + 2, l.find_first_of(L" :", i + 2) - i - 2);
            if (opt == L"ec" || (!opt.empty() && startsWith(L"encodedcommand", opt.c_str()))) enc = true;
            if (opt.size() && startsWith(L"windowstyle", opt.c_str()) && has(l.substr(i, 24), L"hid")) hid = true;
        }
        if (enc) why.push_back(L"Runs an encoded PowerShell command");
        if (hid) why.push_back(L"Runs PowerShell in a hidden window");
        if (has(l, L"downloadstring") || has(l, L"downloadfile") || has(l, L"invoke-webrequest") || has(l, L"invoke-expression") || has(l, L"iex ") || has(l, L"iex(") || has(l, L"irm ") || has(l, L"iwr "))
            why.push_back(L"PowerShell command that loads or runs other code");
    }
    if ((has(l, L"mshta") || has(l, L"regsvr32") || has(l, L"rundll32") || has(l, L"bitsadmin") || has(l, L"certutil") || has(l, L"curl")) && (has(l, L"http:") || has(l, L"https:") || has(l, L"javascript:") || has(l, L"vbscript:")))
        why.push_back(L"A Windows program is used to run code from the web or from the command line");
    if (command.find(Str(40, L' ')) != Str::npos) why.push_back(L"The command has a long run of spaces, which hides what follows");
}
void judgeName(const Str& name, std::vector<Str>& why) {
    bool odd = false, seen = false;
    for (unsigned c : name) {
        if ((c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) || (c >= 0x2060 && c <= 0x2069) || c == 0xFEFF || c == 0x3164 || c == 0x00AD || c < 0x20) odd = true;
        else if (c != L' ' && c != 0xA0 && c != 0x2800) seen = true;
    }
    if (odd) why.push_back(L"The name has invisible or text direction characters");
    else if (!name.empty() && !seen) why.push_back(L"The name is only blank characters");
}
void judgePlace(const Str& path, const Str& windir, std::vector<Str>& why) {
    Str l = lower(path), w = lower(windir) + L"\\";
    if (l.empty()) return;
    static const wchar_t* P[][2] = { { L"\\appdata\\local\\temp\\", L"in a temporary folder" }, { L"\\windows\\temp\\", L"in a temporary folder" }, { L"\\$recycle.bin\\", L"in the Recycle Bin" }, { L"\\downloads\\", L"in the Downloads folder" },
        { L"\\users\\public\\", L"in the Public folder" }, { L"\\desktop\\", L"on the Desktop" }, { L"\\perflogs\\", L"in PerfLogs, which normally holds no programs" } };
    for (auto& p : P) if (has(l, p[0])) { why.push_back(Str(L"The file is ") + p[1]); break; }
    for (const wchar_t* d : { L"debug\\", L"tasks\\", L"fonts\\", L"help\\", L"cursors\\", L"media\\", L"inf\\" })
        if (startsWith(l, (w + d).c_str())) why.push_back(L"The file is in a Windows folder that normally holds no programs");
    size_t dir = l.rfind(L'\\');
    if (dir != Str::npos) {
        Str d = l.substr(0, dir);
        if (endsWith(d, L"\\programdata") || endsWith(d, L"\\appdata\\roaming") || endsWith(d, L"\\appdata\\local")) why.push_back(L"The file is directly in ProgramData or AppData, not in a folder of a program");
    }
    if (l.size() > 2 && l[1] == L':' && l.find(L':', 2) != Str::npos) why.push_back(L"The file is a data stream hidden inside another file");
}
bool windowsName(const Str& path) {
    Str b = baseName(path);
    for (const wchar_t* n : { L"svchost.exe", L"csrss.exe", L"smss.exe", L"lsass.exe", L"services.exe", L"winlogon.exe", L"wininit.exe", L"explorer.exe", L"dwm.exe", L"taskhostw.exe", L"runtimebroker.exe", L"sihost.exe",
        L"ctfmon.exe", L"spoolsv.exe", L"conhost.exe", L"dllhost.exe", L"rundll32.exe", L"userinit.exe", L"fontdrvhost.exe", L"searchindexer.exe", L"audiodg.exe", L"taskmgr.exe", L"cmd.exe", L"powershell.exe", L"ntoskrnl.exe" })
        if (b == n) return true;
    return false;
}
}
