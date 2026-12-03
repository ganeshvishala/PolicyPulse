"""Windows Credential Manager (generic credentials) via ctypes - stdlib only.

    read(target)            -> (username, password) or None
    write(target, user, pw) -> stores / replaces
    delete(target)          -> True if something was deleted

Targets used by PolicyPulse: "PolicyPulse/SMAX", "PolicyPulse/BMC".
Credentials are stored for the signed-in Windows account on this computer
(CRED_PERSIST_LOCAL_MACHINE), so a scheduled task must run as the same
(service) account that ran `itsm creds set`.
Passwords are never printed, logged or written to disk by this module.
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes as _wt

CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2
ERROR_NOT_FOUND = 1168
MAX_BLOB = 5 * 512                    # CRED_MAX_CREDENTIAL_BLOB_SIZE


class WinCredUnavailable(RuntimeError):
    """Not on Windows, or advapi32 could not be loaded."""


class WinCredError(OSError):
    pass


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", FILETIME),
        ("CredentialBlobSize", ctypes.c_uint32),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", ctypes.c_uint32),
        ("AttributeCount", ctypes.c_uint32),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


PCREDENTIAL = ctypes.POINTER(CREDENTIAL)


def _load():
    """advapi32 with argument types set. Tests replace this function."""
    if sys.platform != "win32":
        raise WinCredUnavailable("Windows Credential Manager is only available on Windows")
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
    except OSError as e:
        raise WinCredUnavailable("advapi32 could not be loaded: %s" % e)
    adv.CredReadW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _wt.DWORD, ctypes.POINTER(PCREDENTIAL)]
    adv.CredReadW.restype = _wt.BOOL
    adv.CredWriteW.argtypes = [PCREDENTIAL, _wt.DWORD]
    adv.CredWriteW.restype = _wt.BOOL
    adv.CredDeleteW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _wt.DWORD]
    adv.CredDeleteW.restype = _wt.BOOL
    adv.CredFree.argtypes = [ctypes.c_void_p]
    adv.CredFree.restype = None
    return adv


def _last_error():
    return ctypes.get_last_error()


def available():
    try:
        _load()
        return True
    except WinCredUnavailable:
        return False


def read(target):
    adv = _load()
    p = PCREDENTIAL()
    if not adv.CredReadW(target, CRED_TYPE_GENERIC, 0, ctypes.byref(p)):
        err = _last_error()
        if err == ERROR_NOT_FOUND:
            return None
        raise WinCredError("CredReadW failed (Windows error %d)" % err)
    try:
        c = p.contents
        n = int(c.CredentialBlobSize)
        blob = ctypes.string_at(c.CredentialBlob, n) if n else b""
        return (c.UserName or ""), blob.decode("utf-16-le")
    finally:
        adv.CredFree(p)


def write(target, username, password):
    if not username or not password:
        raise ValueError("username and password are required")
    adv = _load()
    data = password.encode("utf-16-le")
    if len(data) > MAX_BLOB:
        raise ValueError("password too long for Credential Manager")
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    c = CREDENTIAL()
    c.Type = CRED_TYPE_GENERIC
    c.TargetName = target
    c.Comment = "PolicyPulse ITSM (read-only portal access)"
    c.CredentialBlobSize = len(data)
    c.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
    c.Persist = CRED_PERSIST_LOCAL_MACHINE
    c.UserName = username
    ok = adv.CredWriteW(ctypes.byref(c), 0)
    ctypes.memset(buf, 0, len(data))          # wipe our copy of the password
    if not ok:
        raise WinCredError("CredWriteW failed (Windows error %d)" % _last_error())


def delete(target):
    adv = _load()
    if adv.CredDeleteW(target, CRED_TYPE_GENERIC, 0):
        return True
    err = _last_error()
    if err == ERROR_NOT_FOUND:
        return False
    raise WinCredError("CredDeleteW failed (Windows error %d)" % err)
