#include "guard/module_internal.h"
#include "guard/strings.h"
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <map>
#include <mutex>
#include <vector>

namespace {

SigInfo verify_signature(const std::wstring& path) {
    SigInfo out;
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    out.verified = (st == ERROR_SUCCESS);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    if (out.verified) {
        HCERTSTORE store = nullptr;
        HCRYPTMSG msg = nullptr;
        DWORD encType = 0, msgType = 0, fmtType = 0;
        if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
                0, &encType, &msgType, &fmtType, &store, &msg, nullptr)) {
            DWORD cb = 0;
            if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &cb) && cb) {
                std::vector<BYTE> buf(cb);
                if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &cb)) {
                    auto* si = reinterpret_cast<PCMSG_SIGNER_INFO>(buf.data());
                    CERT_INFO ci{};
                    ci.Issuer = si->Issuer;
                    ci.SerialNumber = si->SerialNumber;
                    PCCERT_CONTEXT cert = CertFindCertificateInStore(store,
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                    if (cert) {
                        wchar_t name[512]{};
                        CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 512);
                        out.signer = name;
                        CertFreeCertificateContext(cert);
                    }
                }
            }
            if (msg) CryptMsgClose(msg);
            if (store) CertCloseStore(store, 0);
        }
    }
    return out;
}

std::mutex g_sig_mtx;
std::map<std::wstring, SigInfo> g_sig_cache;

} // namespace

bool signer_allowed(const std::wstring& signer) {
    std::wstring s = lower_wide(signer);
    static const wchar_t* ok[] = { L"microsoft", L"oracle", L"adoptium", L"eclipse", L"java", L"temurin" };
    for (auto p : ok) {
        if (s.find(p) != std::wstring::npos) return true;
    }
    return false;
}

SigInfo verify_cached(const std::wstring& path) {
    std::lock_guard<std::mutex> lk(g_sig_mtx);
    auto it = g_sig_cache.find(path);
    if (it != g_sig_cache.end()) return it->second;
    SigInfo r = verify_signature(path);
    g_sig_cache[path] = r;
    return r;
}
