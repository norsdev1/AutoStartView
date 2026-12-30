#include "win.hpp"
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <cstdio>
#include <vector>

struct Signer { std::wstring name; bool microsoft = false; };

static Signer signerOf(HANDLE state) {
    Signer out;
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(state);
    CRYPT_PROVIDER_SGNR* sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* pc = sg ? WTHelperGetProvCertFromChain(sg, 0) : nullptr;
    if (!pc || !pc->pCert) return out;
    wchar_t name[256] = {};
    CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256);
    out.name = name;
    // Microsoft also signs drivers of other companies: only its own names count, and only under a real Microsoft root.
    bool own = false;
    for (const wchar_t* n : { L"Microsoft Corporation", L"Microsoft Windows", L"Microsoft Windows Publisher", L"Microsoft Dynamic Code Publisher", L"Microsoft Windows Kits Publisher", L".NET" }) own = own || out.name == n;
    if (own && sg->pChainContext)
        for (DWORD flags : { 0ul, 0x00020000ul }) {                         // 0x20000: also the roots Microsoft uses for programs
            CERT_CHAIN_POLICY_PARA para = {}; para.cbSize = sizeof para; para.dwFlags = flags;
            CERT_CHAIN_POLICY_STATUS st = {}; st.cbSize = sizeof st;
            if (CertVerifyCertificateChainPolicy((LPCSTR)7 /* CERT_CHAIN_POLICY_MICROSOFT_ROOT */, sg->pChainContext, &para, &st) && !st.dwError) out.microsoft = true;
        }
    return out;
}

// Runs WinVerifyTrust on prepared data; returns the trust result and fills the signer on success.
static LONG verify(WINTRUST_DATA& wd, Signer& signer) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    if (r == ERROR_SUCCESS || r == CERT_E_EXPIRED) signer = signerOf(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return r;
}

// The SHA256-capable catalog functions are looked up at run time: not every import library has them.
using AcquireFn = BOOL(WINAPI*)(HCATADMIN*, const GUID*, PCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
using HashFn = BOOL(WINAPI*)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);

static bool catalogSigned(const std::wstring& path, HANDLE file, Signer& signer) {
    static const GUID driverAction = DRIVER_ACTION_VERIFY;
    static HMODULE wt = LoadLibraryW(L"wintrust.dll");
    static auto acquire2 = (AcquireFn)(void*)GetProcAddress(wt, "CryptCATAdminAcquireContext2");
    static auto hash2 = (HashFn)(void*)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle2");
    if (!acquire2 || !hash2) return false;
    HCATADMIN admin = nullptr;
    // SHA256 catalogs first (Windows 10/11), then SHA1 ones
    for (const wchar_t* alg : {L"SHA256", (const wchar_t*)nullptr}) {
        if (!acquire2(&admin, &driverAction, alg, nullptr, 0)) continue;
        BYTE hash[64];
        DWORD hashLen = sizeof hash;
        SetFilePointer(file, 0, nullptr, FILE_BEGIN);
        bool found = false;
        if (hash2(admin, file, &hashLen, hash, 0)) {
            HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash, hashLen, 0, nullptr);
            if (cat) {
                CATALOG_INFO ci = {};
                ci.cbStruct = sizeof ci;
                if (CryptCATCatalogInfoFromContext(cat, &ci, 0)) {
                    wchar_t tag[129] = {};
                    for (DWORD i = 0; i < hashLen && i < 64; i++) swprintf(tag + i * 2, 3, L"%02X", hash[i]);
                    WINTRUST_CATALOG_INFO wc = {};
                    wc.cbStruct = sizeof wc;
                    wc.pcwszCatalogFilePath = ci.wszCatalogFile;
                    wc.pcwszMemberFilePath = path.c_str();
                    wc.pcwszMemberTag = tag;
                    wc.hMemberFile = file;
                    wc.pbCalculatedFileHash = hash;
                    wc.cbCalculatedFileHash = hashLen;
                    wc.hCatAdmin = admin;
                    WINTRUST_DATA wd = {};
                    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                    wd.pCatalog = &wc;
                    found = verify(wd, signer) == ERROR_SUCCESS;
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        if (found) return true;
    }
    return false;
}

std::string fileSha256(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return "";
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    std::string out;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
        std::vector<BYTE> buf(1 << 20);
        DWORD got = 0, n = 32;
        BYTE h[32];
        bool ok;
        while ((ok = ReadFile(file, buf.data(), DWORD(buf.size()), &got, nullptr)) && got) if (!CryptHashData(hash, buf.data(), got, 0)) { ok = false; break; }
        if (ok && CryptGetHashParam(hash, HP_HASHVAL, h, &n, 0))
            for (BYTE b : h) { char t[3]; snprintf(t, sizeof t, "%02x", b); out += t; }
    }
    if (hash) CryptDestroyHash(hash);
    if (prov) CryptReleaseContext(prov, 0);
    CloseHandle(file);
    return out;
}

bool localPath(const std::wstring& p) {
    if (p.size() < 4 || p[1] != L':' || p[2] != L'\\') return false;
    const wchar_t root[] = { p[0], L':', L'\\', 0 };
    return GetDriveTypeW(root) != DRIVE_REMOTE;
}

static void versionInfo(const std::wstring& path, FileCheck& fc) {
    DWORD zero, n = GetFileVersionInfoSizeW(path.c_str(), &zero);
    if (!n) return;
    std::vector<BYTE> b(n);
    struct { WORD lang, page; }* tr = nullptr;
    UINT len = 0;
    if (!GetFileVersionInfoW(path.c_str(), 0, n, b.data()) || !VerQueryValueW(b.data(), L"\\VarFileInfo\\Translation", (void**)&tr, &len) || len < 4) return;
    auto get = [&](const wchar_t* what) {
        wchar_t q[80]; wchar_t* v = nullptr; UINT c = 0;
        swprintf(q, 80, L"\\StringFileInfo\\%04x%04x\\%ls", tr->lang, tr->page, what);
        std::wstring s = VerQueryValueW(b.data(), q, (void**)&v, &c) && v && c ? std::wstring(v, c) : L"";
        return asv::trim(s.substr(0, s.find(L'\0')));
    };
    fc.company = get(L"CompanyName"); fc.description = get(L"FileDescription"); fc.original = get(L"OriginalFilename");
}

FileCheck checkFile(const std::wstring& given) {
    FileCheck fc;
    std::wstring path = given;
    if (path.compare(0, 2, L"\\\\") == 0) { fc.state = State::Network; return fc; }     // never connect to another PC
    if (path.size() < 4 || path[1] != L':' || path[2] != L'\\') { if (!path.empty()) fc.state = State::NotOnDisk; return fc; }
    if (!localPath(path)) { fc.state = State::Network; return fc; }
    const wchar_t root[] = { path[0], L':', L'\\', 0 };
    if (path.size() >= MAX_PATH) path = L"\\\\?\\" + path;
    WIN32_FILE_ATTRIBUTE_DATA ad = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &ad)) {
        DWORD e = GetLastError();
        if (e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION) { fc.state = State::OnDisk; fc.signature = L"No access"; return fc; }
        fc.state = GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, nullptr, 0) ? State::NotOnDisk : State::NoDrive;
        return fc;
    }
    auto time = [](const FILETIME& f) { return uint64_t(f.dwHighDateTime) << 32 | f.dwLowDateTime; };
    fc.state = State::OnDisk;
    fc.modified = time(ad.ftLastWriteTime); fc.created = time(ad.ftCreationTime);
    if (ad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return fc;
    if (ad.dwFileAttributes & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)) { fc.signature = L"No access"; return fc; }     // only in the cloud: reading it would download it
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) { fc.signature = L"No access"; return fc; }
    WINTRUST_FILE_INFO fi = {};
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = path.c_str();
    fi.hFile = file;
    WINTRUST_DATA wd = {};
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    Signer who;
    LONG r = verify(wd, who);
    if (r == ERROR_SUCCESS) fc.signature = L"Signed";
    else if (r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN)
        fc.signature = catalogSigned(path, file, who) ? L"Signed" : L"Unsigned";
    else fc.signature = L"Invalid";
    fc.signer = who.name;
    fc.microsoft = fc.signature == L"Signed" && who.microsoft;
    CloseHandle(file);
    versionInfo(path, fc);
    return fc;
}
