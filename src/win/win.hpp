// Windows side: reading every autostart location of this PC, checks of the files on disk.
#pragma once
#ifndef UNICODE
#define UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <string>
#include <vector>
#include "../core/parse.hpp"

std::wstring widen(const std::string& s);
std::string narrow(const std::wstring& s);

// verify.cpp
enum class State { None, Checking, OnDisk, NotOnDisk, NoDrive, Network };   // None: the entry has no file
struct FileCheck {
    State state = State::None;
    uint64_t created = 0, modified = 0;                     // FILETIME, 0 if not on disk
    std::wstring signature, signer;                         // signature: Signed, Unsigned, Invalid, No access or empty
    std::wstring company, description, original;            // from the version information of the file: anyone can write these
    bool microsoft = false;                                 // signed by Microsoft itself, proven by a Microsoft root certificate
};
FileCheck checkFile(const std::wstring& path);
std::string fileSha256(const std::wstring& path);           // "" if it cannot be read
bool localPath(const std::wstring& path);                   // a full path on a drive of this PC: only those are ever touched

// scan.cpp
enum Cat { CAT_LOGON, CAT_TASKS, CAT_SERVICES, CAT_DRIVERS, CAT_EXPLORER, CAT_WINLOGON, CAT_HIJACKS, CAT_COM, CAT_APPINIT, CAT_BOOT, CAT_KNOWN, CAT_LSA, CAT_PRINT, CAT_WINSOCK, CAT_NETWORK, CAT_WMI, CAT_OFFICE, CAT_CODECS, CAT_COUNT };
extern const wchar_t* CAT_NAMES[CAT_COUNT];
enum class Life { Enabled, Disabled, Removed };             // Removed: only a trace of it is left
struct Entry {
    Cat cat = CAT_LOGON;
    Life life = Life::Enabled;
    std::wstring type, name, command, path, host;           // type: "Run", "Service"...; host: the program that runs path
    std::wstring place, key;                                // where it is written; key: the same as a registry key, or ""
    std::wstring user;
    uint64_t time = 0;                                      // last change of the place, FILETIME
    bool code = false;                                      // runs code that is in the command itself
    bool other = false;                                     // the command names more than the checked file, see Target
    bool rare = false;                                      // a place where normal programs seldom are
    std::vector<std::pair<std::wstring, std::wstring>> more;
    std::vector<std::wstring> why;                          // reasons to look closer
};
struct Scan { std::vector<Entry> entries; std::vector<std::wstring> notes; };
void scanPC(Scan& out);
void judgeFile(Entry& e, const FileCheck& f);               // the reasons that need the file check

// events.cpp
struct Event { uint64_t time = 0; std::wstring user; std::vector<std::wstring> data; };
bool readEvents(const wchar_t* log, const wchar_t* query, std::vector<Event>& out);     // newest first
std::wstring accountName(const std::wstring& sid);          // the SID itself if it has no name
