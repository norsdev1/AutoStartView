#include "win.hpp"
#include <winevt.h>
#include <sddl.h>

std::wstring widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), &w[0], n);
    return w;
}
std::string narrow(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring nameOf(PSID sid) {
    wchar_t name[256], dom[256]; DWORD n = 256, d = 256; SID_NAME_USE use;
    return LookupAccountSidW(nullptr, sid, name, &n, dom, &d, &use) ? name : L"";
}
std::wstring accountName(const std::wstring& text) {
    PSID sid = nullptr;
    if (text.compare(0, 2, L"S-") != 0 || !ConvertStringSidToSidW(text.c_str(), &sid)) return text;
    std::wstring n = nameOf(sid);
    LocalFree(sid);
    return n.empty() ? text : n;
}

static std::vector<uint8_t> render(EVT_HANDLE ctx, EVT_HANDLE ev, DWORD& count) {
    DWORD need = 0;
    count = 0;
    EvtRender(ctx, ev, EvtRenderEventValues, 0, nullptr, &need, &count);
    std::vector<uint8_t> b(need);
    if (!need || !EvtRender(ctx, ev, EvtRenderEventValues, need, b.data(), &need, &count)) { count = 0; b.clear(); }
    return b;
}
bool readEvents(const wchar_t* log, const wchar_t* query, std::vector<Event>& out) {
    EVT_HANDLE q = EvtQuery(nullptr, log, query, EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) return false;
    EVT_HANDLE sys = EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), usr = EvtCreateRenderContext(0, nullptr, EvtRenderContextUser);
    EVT_HANDLE ev[64]; DWORD got = 0;
    while (sys && usr && out.size() < 20000 && EvtNext(q, 64, ev, 5000, 0, &got))
        for (DWORD i = 0; i < got; i++) {
            Event e; DWORD n = 0;
            auto s = render(sys, ev[i], n);
            auto* v = (EVT_VARIANT*)s.data();
            if (n > EvtSystemTimeCreated && v[EvtSystemTimeCreated].Type == EvtVarTypeFileTime) e.time = v[EvtSystemTimeCreated].FileTimeVal;
            if (n > EvtSystemUserID && v[EvtSystemUserID].Type == EvtVarTypeSid) e.user = nameOf(v[EvtSystemUserID].SidVal);
            auto u = render(usr, ev[i], n);
            v = (EVT_VARIANT*)u.data();
            for (DWORD k = 0; k < n; k++) e.data.push_back(v[k].Type == EvtVarTypeString && v[k].StringVal ? v[k].StringVal : L"");
            out.push_back(std::move(e));
            EvtClose(ev[i]);
        }
    if (sys) EvtClose(sys);
    if (usr) EvtClose(usr);
    EvtClose(q);
    return true;
}
