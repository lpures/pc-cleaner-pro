"""
Проверка цифровой подписи Authenticode через WinAPI (ctypes, без внешних зависимостей).

verify_signature(path) -> (is_valid: bool, signer: str)

* WinVerifyTrust — проверяет, что встроенная подпись валидна (без обращения к сети).
* CryptQueryObject + CryptMsgGetParam + CertFindCertificateInStore — извлекают
  имя подписанта (например, "Microsoft Corporation", "NVIDIA Corporation").

Примечание: многие системные файлы Windows подписаны через каталоги (.cat),
а не встроенной подписью — для них signer будет пустым, но такие файлы
и так распознаются по расположению в C:\\Windows.
"""
from __future__ import annotations

import ctypes
import os
import threading
from ctypes import wintypes
from functools import lru_cache

_wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


# {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
    0x00AAC56B, 0xCD44, 0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p)]


WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000

_wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
_wintrust.WinVerifyTrust.restype = ctypes.c_long


class CRYPTOAPI_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


class CRYPT_ALGORITHM_IDENTIFIER(ctypes.Structure):
    _fields_ = [("pszObjId", ctypes.c_char_p), ("Parameters", CRYPTOAPI_BLOB)]


class CRYPT_BIT_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
                ("cUnusedBits", wintypes.DWORD)]


class CERT_PUBLIC_KEY_INFO(ctypes.Structure):
    _fields_ = [("Algorithm", CRYPT_ALGORITHM_IDENTIFIER), ("PublicKey", CRYPT_BIT_BLOB)]


class CMSG_SIGNER_INFO(ctypes.Structure):
    _fields_ = [("dwVersion", wintypes.DWORD), ("Issuer", CRYPTOAPI_BLOB),
                ("SerialNumber", CRYPTOAPI_BLOB), ("HashAlgorithm", CRYPT_ALGORITHM_IDENTIFIER),
                ("HashEncryptionAlgorithm", CRYPT_ALGORITHM_IDENTIFIER),
                ("EncryptedHash", CRYPTOAPI_BLOB), ("AuthAttrs", CRYPTOAPI_BLOB),
                ("UnauthAttrs", CRYPTOAPI_BLOB)]


class CERT_INFO(ctypes.Structure):
    _fields_ = [("dwVersion", wintypes.DWORD), ("SerialNumber", CRYPTOAPI_BLOB),
                ("SignatureAlgorithm", CRYPT_ALGORITHM_IDENTIFIER), ("Issuer", CRYPTOAPI_BLOB),
                ("NotBefore", wintypes.FILETIME), ("NotAfter", wintypes.FILETIME),
                ("Subject", CRYPTOAPI_BLOB), ("SubjectPublicKeyInfo", CERT_PUBLIC_KEY_INFO),
                ("IssuerUniqueId", CRYPT_BIT_BLOB), ("SubjectUniqueId", CRYPT_BIT_BLOB),
                ("cExtension", wintypes.DWORD), ("rgExtension", ctypes.c_void_p)]


CERT_QUERY_OBJECT_FILE = 1
CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 1
CMSG_SIGNER_INFO_PARAM = 6
ENCODING = 0x00000001 | 0x00010000  # X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
CERT_FIND_SUBJECT_CERT = 11 << 16
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4

_crypt32.CryptQueryObject.argtypes = [
    wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
_crypt32.CryptQueryObject.restype = wintypes.BOOL
_crypt32.CryptMsgGetParam.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                      ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
_crypt32.CryptMsgGetParam.restype = wintypes.BOOL
_crypt32.CertFindCertificateInStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                                wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
_crypt32.CertFindCertificateInStore.restype = ctypes.c_void_p
_crypt32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                        ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
_crypt32.CertGetNameStringW.restype = wintypes.DWORD
_crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
_crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
_crypt32.CryptMsgClose.argtypes = [ctypes.c_void_p]

_lock = threading.Lock()  # WinVerifyTrust потокобезопасен, но кэш проще защитить


def _is_trusted(path: str) -> bool:
    file_info = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), path, None, None)
    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = WTD_UI_NONE
    data.fdwRevocationChecks = WTD_REVOKE_NONE
    data.dwUnionChoice = WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(file_info)
    data.dwStateAction = WTD_STATEACTION_VERIFY
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
    guid = GUID.from_buffer_copy(WINTRUST_ACTION_GENERIC_VERIFY_V2)
    result = _wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data))
    data.dwStateAction = WTD_STATEACTION_CLOSE
    _wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data))
    return result == 0


def _signer_name(path: str) -> str:
    h_store, h_msg = ctypes.c_void_p(), ctypes.c_void_p()
    enc, ctype, fmt = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
    ok = _crypt32.CryptQueryObject(
        CERT_QUERY_OBJECT_FILE, ctypes.c_wchar_p(path),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
        ctypes.byref(enc), ctypes.byref(ctype), ctypes.byref(fmt),
        ctypes.byref(h_store), ctypes.byref(h_msg), None)
    if not ok:
        return ""
    cert = None
    try:
        size = wintypes.DWORD()
        if not _crypt32.CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, None, ctypes.byref(size)):
            return ""
        buf = ctypes.create_string_buffer(size.value)
        if not _crypt32.CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, buf, ctypes.byref(size)):
            return ""
        signer = CMSG_SIGNER_INFO.from_buffer(buf)
        info = CERT_INFO()
        info.Issuer = signer.Issuer
        info.SerialNumber = signer.SerialNumber
        cert = _crypt32.CertFindCertificateInStore(h_store, ENCODING, 0, CERT_FIND_SUBJECT_CERT,
                                                   ctypes.byref(info), None)
        if not cert:
            return ""
        name = ctypes.create_unicode_buffer(256)
        _crypt32.CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, name, 256)
        return name.value
    finally:
        if cert:
            _crypt32.CertFreeCertificateContext(cert)
        if h_store:
            _crypt32.CertCloseStore(h_store, 0)
        if h_msg:
            _crypt32.CryptMsgClose(h_msg)


@lru_cache(maxsize=4096)
def verify_signature(path: str) -> tuple[bool, str]:
    """Возвращает (подпись валидна, имя подписанта). Результаты кэшируются."""
    if not path or not os.path.isfile(path):
        return False, ""
    try:
        st = os.stat(path)
    except OSError:
        return False, ""
    try:
        signer = _signer_name(path)
        trusted = _is_trusted(path) if signer else False
        return trusted, signer
    except OSError:
        return False, ""
    finally:
        # Чтение файла обновляет atime — восстанавливаем, чтобы не портить
        # данные «последнего использования» (получится, если есть права на запись).
        try:
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        except OSError:
            pass
