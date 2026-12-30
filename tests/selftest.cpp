// Checks for src/core on values made here, so no sample files are needed.
// g++ -std=c++17 -fsanitize=address,undefined tests/selftest.cpp src/core/*.cpp -o selftest && ./selftest
#include "../src/core/parse.hpp"
#include <cstdio>
#include <random>
#include <set>
using namespace asv;

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static std::set<Str> files;
static Pc pc() {
    Pc p; p.windir = L"C:\\Windows";
    p.expand = [](const Str& s) { size_t i = lower(s).find(L"%windir%"); return i == Str::npos ? s : s.substr(0, i) + L"C:\\Windows" + s.substr(i + 8); };
    p.exists = [](const Str& s) { return files.count(lower(s)) > 0; };
    p.find = [](const Str& s) { Str l = lower(s); for (Str c : { L"c:\\windows\\system32\\" + l, L"c:\\windows\\system32\\" + l + L".exe" }) if (files.count(c)) return c; return Str(); };
    return p;
}
static void put(Bytes& b, uint32_t v, int n) { for (int i = 0; i < n; i++) b.push_back(uint8_t(v >> 8 * i)); }
static void text(Bytes& b, const Str& s) { put(b, uint32_t(s.size() * 2), 4); for (wchar_t c : s) put(b, uint32_t(c), 2); }
static bool judged(void (*f)(const Str&, std::vector<Str>&), const Str& s) { std::vector<Str> w; f(s, w); return !w.empty(); }

int main() {
    files = { L"c:\\windows\\system32\\cmd.exe", L"c:\\windows\\system32\\rundll32.exe", L"c:\\windows\\system32\\powershell.exe", L"c:\\windows\\system32\\wscript.exe", L"c:\\windows\\system32\\shell32.dll",
              L"c:\\windows\\system32\\conhost.exe", L"c:\\windows\\system32\\mshta.exe", L"c:\\windows\\system32\\regsvr32.exe", L"c:\\program files\\my app\\app.exe", L"c:\\x\\run me.bat", L"c:\\x\\a.ps1" };
    Pc p = pc();
    auto path = [&](const wchar_t* c) { return lower(resolve(c, p).path); };
    auto code = [&](const wchar_t* c) { return resolve(c, p).code; };

    // plain programs
    CHECK(path(L"\"C:\\Program Files\\My App\\app.exe\" -x") == L"c:\\program files\\my app\\app.exe");
    CHECK(path(L"C:\\Program Files\\My App\\app.exe -x") == L"c:\\program files\\my app\\app.exe");
    CHECK(path(L"C:\\Program Files\\My App\\app -x") == L"c:\\program files\\my app\\app.exe");
    CHECK(path(L"C:\\Gone Folder\\old.exe /tray \"a b\"") == L"c:\\gone folder\\old.exe");
    CHECK(path(L"\\SystemRoot\\System32\\drivers\\x.sys") == L"c:\\windows\\system32\\drivers\\x.sys");
    CHECK(path(L"\\??\\C:\\t\\kd.sys") == L"c:\\t\\kd.sys");
    CHECK(path(L"System32\\drivers\\x.sys") == L"c:\\windows\\system32\\drivers\\x.sys");
    CHECK(path(L"%windir%\\system32\\cmd.exe") == L"c:\\windows\\system32\\cmd.exe");
    CHECK(path(L"") == L"" && path(L"\"") == L"" && path(L"   ") == L"");
    // programs that run something else
    CHECK(path(L"rundll32.exe shell32.dll,Control_RunDLL") == L"c:\\windows\\system32\\shell32.dll");
    CHECK(path(L"rundll32 \"C:\\t\\a b.dll\",Go") == L"c:\\t\\a b.dll");
    CHECK(path(L"cmd /c \"C:\\x\\run me.bat\"") == L"c:\\x\\run me.bat");
    CHECK(path(L"cmd.exe /q /c start \"\" /min \"C:\\x\\run me.bat\"") == L"c:\\x\\run me.bat");
    CHECK(code(L"cmd /c del /q C:\\t\\x.txt") && path(L"cmd /c del /q x") == L"");
    CHECK(path(L"powershell -NoP -W Hidden -ExecutionPolicy Bypass -File C:\\x\\a.ps1") == L"c:\\x\\a.ps1");
    CHECK(code(L"powershell -nop -enc SQBFAFgA") && code(L"powershell iex(irm x)"));
    CHECK(path(L"wscript.exe //B \"C:\\t\\s.vbs\"") == L"c:\\t\\s.vbs");
    CHECK(code(L"mshta http://x/a.hta") && code(L"mshta vbscript:Close(1)") && code(L"regsvr32 /s /i:http://x/a.sct scrobj.dll"));
    CHECK(path(L"conhost --headless powershell -file C:\\x\\a.ps1") == L"c:\\x\\a.ps1");
    CHECK(resolve(L"cmd /c powershell -file C:\\x\\a.ps1", p).host.find(L" > ") != Str::npos);

    // what must never count as a clean Windows program
    CHECK(path(L"C:\\hack\\cmd.exe /c notepad.exe") == L"c:\\hack\\cmd.exe" && path(L"C:\\Windows\\Temp\\rundll32.exe shell32.dll,X") == L"c:\\windows\\temp\\rundll32.exe");
    CHECK(resolve(L"C:\\hack\\python.exe C:\\Windows\\System32\\cmd.exe", p).other && resolve(L"C:\\Windows\\explorer.exe C:\\hack\\a.exe", p).other && resolve(L"msiexec /i http://a/b.msi", p).other);
    CHECK(resolve(L"rundll32 shell32.dll,ShellExec_RunDLL D:\\a.exe", p).other && resolve(L"cmd /c conhost D:\\a.exe", p).other);
    CHECK(!resolve(L"C:\\Windows\\System32\\cmd.exe", p).other && !resolve(L"rundll32 C:\\Windows\\System32\\shell32.dll,X", p).other && !resolve(L"\"C:\\Program Files\\My App\\app.exe\" -x", p).other);
    // task cache
    Bytes b; put(b, 3, 2); text(b, L"Author");
    put(b, 0x6666, 2); text(b, L""); text(b, L"C:\\a.exe"); text(b, L"-x"); text(b, L""); put(b, 0, 2);
    Bytes full = b; put(full, 0x7777, 2); text(full, L""); for (int i = 0; i < 16; i++) full.push_back(uint8_t(i)); text(full, L"data");
    std::vector<Action> a;
    CHECK(parseActions(full, a) && a.size() == 2 && a[0].command == L"C:\\a.exe" && a[0].args == L"-x" && a[1].kind == Action::Com && a[1].clsid == L"{03020100-0504-0706-0809-0A0B0C0D0E0F}");
    for (size_t n = 0; n < full.size(); n++) { a.clear(); Bytes cut(full.begin(), full.begin() + n); bool ok = parseActions(cut, a); if (n != b.size() && n != 18) CHECK(!ok); }
    std::mt19937 rnd(1);
    for (int i = 0; i < 200000; i++) { Bytes f = full; for (int k = 0; k < 3; k++) f[rnd() % f.size()] = uint8_t(rnd()); a.clear(); parseActions(f, a); }

    TaskFile t = parseTaskFile(L"<Task version=\"1.2\"><RegistrationInfo><Author>me &amp; you</Author></RegistrationInfo><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger><BootTrigger /></Triggers>"
        L"<Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><Enabled>true</Enabled><Hidden>true</Hidden></Settings>"
        L"<Actions Context=\"Author\"><Exec><Command>\"C:\\a b.exe\"</Command><Arguments>&amp;lt; &quot;x&quot;</Arguments></Exec><Exec><Command>b</Command></Exec></Actions></Task>");
    CHECK(t.enabled && t.hidden && t.highest && t.user == L"S-1-5-18" && t.author == L"me & you" && t.triggers == L"At startup, At logon");
    CHECK(t.actions.size() == 2 && t.actions[0].args == L"&lt; \"x\"");
    CHECK(!parseTaskFile(L"<Settings><Enabled>false</Enabled></Settings>").enabled && parseTaskFile(L"<Settings").enabled);

    CHECK(noVersion(L"Updater (Svc159.0.8140.0)") == L"Updater (Svc)" && noVersion(L"kd123") == L"kd123" && noVersion(L"a1.5b") == L"a1.5b" && noVersion(L"v1.2.3.") == L"v." && noVersion(L"..1..2..") == L"..1..2..");
    // rules
    CHECK(judged(judgeCommand, L"powershell -w hidden -e AAAA") && judged(judgeCommand, L"mshta http://a/b") && !judged(judgeCommand, L"powershell -ExecutionPolicy Bypass -File a.ps1") && !judged(judgeCommand, L"C:\\a.exe --update"));
    CHECK(judged(judgeName, L"a\x202E" L"exe") && judged(judgeName, L"  ") && !judged(judgeName, L"Güncelleme şöyle"));
    std::vector<Str> w; judgePlace(L"C:\\Program Files\\A\\a.exe", L"C:\\Windows", w); judgePlace(L"C:\\Windows\\System32\\a.exe", L"C:\\Windows", w); CHECK(w.empty());
    judgePlace(L"C:\\Users\\a\\AppData\\Local\\Temp\\a.exe", L"C:\\Windows", w); CHECK(w.size() == 1);
    judgePlace(L"C:\\a.txt:b.exe", L"C:\\Windows", w); CHECK(w.size() == 2);
    judgePlace(L"C:\\Windows\\Fonts\\a.exe", L"C:\\Windows", w); judgePlace(L"C:\\ProgramData\\a.exe", L"C:\\Windows", w); CHECK(w.size() == 4);
    CHECK(windowsName(L"C:\\x\\SVCHOST.EXE") && !windowsName(L"C:\\x\\svchost1.exe"));

    puts(fails ? "FAILED" : "all checks passed");
    return fails != 0;
}
