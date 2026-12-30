// Parts that need no Windows: commands, scheduled task data and the rules for suspicious entries.
#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace asv {
using Str = std::wstring;
using Bytes = std::vector<uint8_t>;

Str lower(Str s);                                   // ASCII only: used for paths, commands and names of Windows
Str trim(const Str& s);
Str noVersion(const Str& s);                        // "Updater159.0.8140.0" -> "Updater"; other numbers stay
Str baseName(const Str& path);                      // lower case
bool has(const Str& lowerText, const wchar_t* part);
bool startsWith(const Str& text, const wchar_t* start);
Str utf16(const uint8_t* p, size_t bytes);          // stops at the first NUL

// What the command resolver has to ask the PC.
struct Pc {
    Str windir;                                     // C:\Windows
    std::function<Str(const Str&)> expand;          // %variables%
    std::function<bool(const Str&)> exists;         // is it a file?
    std::function<Str(const Str&)> find;            // "cmd.exe" -> full path, or ""
};
struct Target {
    Str path;                                       // the file that really runs, "" if there is none
    Str host;                                       // the program that runs it (rundll32, cmd, powershell...), or ""
    bool code = false;                              // the code is in the command line itself, or is loaded from the web
    bool other = false;                             // it also names a file outside Windows or a web address, or its host is not from Windows
};
bool inSystem(const Str& path, const Str& windir);  // directly in System32 or SysWOW64, or in their PowerShell folder
Target resolve(const Str& command, const Pc& pc);
Str cleanPath(const Str& path, const Pc& pc);       // \??\, \SystemRoot\ and other ways Windows writes a path

struct Action { enum Kind { Exec, Com, Mail, Message } kind = Exec; Str command, args, clsid; };
bool parseActions(const Bytes& b, std::vector<Action>& out);    // "Actions" value of a task in the task cache
Str guidText(const uint8_t* p);

struct TaskFile { bool enabled = true, hidden = false, highest = false; Str user, author, description, triggers, text; std::vector<Action> actions; };
TaskFile parseTaskFile(const Str& xml);             // text: the file with &amp; and the like undone

// Reasons to look closer; empty when there is none.
void judgeCommand(const Str& command, std::vector<Str>& why);
void judgeName(const Str& name, std::vector<Str>& why);
void judgePlace(const Str& path, const Str& windir, std::vector<Str>& why);
bool windowsName(const Str& path);                  // named like a program of Windows that is often imitated
}
