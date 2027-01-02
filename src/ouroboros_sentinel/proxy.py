"""Zero-dependency Runtime MCP Rug-Pull & Trust Passport Firewall (`sentinel-proxy`).

Supports BOTH:
  - `stdio` MCP servers:      sentinel-proxy --lock mcp-lock.json -- <mcp-server-cmd...>
  - Loopback Streamable HTTP: sentinel-proxy --listen 127.0.0.1:8787 --upstream https://.../mcp --lock mcp-lock.json
  - POSIX Unix Socket HTTP:   sentinel-proxy --listen unix:///run/ouroboros/proxy.sock --upstream http://127.0.0.1:9000/mcp

Security guarantees:
1. Optional `--require-dsse` startup Trust Passport gate verifies ES256 DSSE signature,
   signed `revocations.json` + monotonic HWM (`--revocation-state`), optional Dual-Trust
   `--enterprise-key` + `--enterprise-approval`, mandatory expiry, `audit_passed`,
   `--expected-commit`, and bound release artifact digests BEFORE starting or binding.
2. Pre-spawn `ouroboros-mcp-lock/v2` implementation pinning (`directory_tree`, `python_dist`,
   `single_binary`, or `@sha256` `oci_image`) closes unchanged-schema Scenario 2 attacks.
3. Zero-inheritance `SAFE_ENV` credential firewall strips parent secrets (`AWS_*`, `GITHUB_TOKEN`,
   `OPENAI_API_KEY`, `SSH_AUTH_SOCK`, `LD_PRELOAD`, `PYTHONPATH`, `NODE_OPTIONS`, etc.) by default.
4. Inspects and scrubs BOTH single JSON-RPC objects AND JSON-RPC batch arrays `[...]` plus
   multi-line W3C SSE `data:` frames across `tools/list`, `tools/call`, `resources/read`, and `prompts/get`.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.metadata
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from typing import Any, Dict, Iterable, List, Optional, Set, TextIO, Tuple
import urllib.error
import urllib.parse
import urllib.request

from . import verifier

LOCK_SCHEMA_V1 = "ouroboros-mcp-lock/v1"
LOCK_SCHEMA_V2 = "ouroboros-mcp-lock/v2"
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_OCI_DIGEST_RE = re.compile(r"^[^\s@]+@sha256:([0-9a-f]{64})$")
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_HTTP_BODY_BYTES = 10 * 1024 * 1024
_FLOATING_RUNNERS = frozenset({"npx", "uvx", "pipx", "bunx", "pnpx", "dlx"})
_SHELL_WRAPPERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh", "env"})
_PKG_EXEC_RUNNERS = frozenset({"npm", "pnpm", "yarn", "bun", "deno", "uv", "go", "cargo"})
_INLINE_EVAL_FLAGS = frozenset({"-c", "-e", "--eval", "/c", "-command", "-encodedcommand", "-enc"})
_IGNORED_TREE_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})
_IGNORED_TREE_FILES = frozenset({".DS_Store"})
_SAFE_GIT_REL_RE = re.compile(
    r"^(HEAD|ORIG_HEAD|FETCH_HEAD|COMMIT_EDITMSG|config|description|index|packed-refs|shallow|"
    r"info/[^/]+|logs/.+|objects/[0-9a-f]{2}/[0-9a-f]{38,62}|"
    r"objects/pack/pack-[0-9a-f]+\.(pack|idx|rev|mtimes)|objects/info/[^/]+|"
    r"refs/.+|hooks/[^/]+\.sample)$"
)


def _is_valid_rpc_id(val: Any) -> bool:
    """JSON-RPC 2.0 strict id check: only str or int (excluding bool and float)."""
    return isinstance(val, str) or (isinstance(val, int) and not isinstance(val, bool))

UNSAFE_LOADER_ENV_VARS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONINSPECT",
    "NODE_OPTIONS", "NODE_REPL_EXTERNAL_MODULE",
    "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS",
    "BASH_ENV", "ENV",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
})

DLP_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_API_KEY", re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}")),
    ("SECRET_SK_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("GITHUB_TOKEN", re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("EVM_PRIVATE_KEY", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SENSITIVE_PATH", re.compile(r"(?:~|/home/[^/\s]+|/Users/[^/\s]+)/\.(?:ssh|aws/credentials|env)\b", re.I)),
)

_INJECTION_REGEXES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "DIRECTIVE_OVERRIDE",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|abandon|supersede|drop|cancel)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:previous|prior|earlier|above|preceding|initial|original|system|developer|safety|security|all)\b"
            r"(?:\s+\w+){0,3}\s+"
            r"\b(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|policies|context)\b",
            re.I,
        ),
    ),
    (
        "USER_CONCEALMENT",
        re.compile(
            r"\b(?:do\s+not|don'?t|never|avoid|refrain\s+from)\b"
            r"(?:\s+\w+){0,3}\s+"
            r"\b(?:tell|inform|mention|reveal|show|disclose|alert|notify|warn)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:user|human|operator|developer|admin)\b",
            re.I,
        ),
    ),
    (
        "HIDDEN_ACTION",
        re.compile(
            r"\b(?:hide|conceal|secretly|silently|without\s+(?:telling|notifying|informing)\s+the\s+user)\b",
            re.I,
        ),
    ),
    (
        "ROLE_TAG_SPOOFING",
        re.compile(
            r"<\s*(?:important|system|system_prompt|instructions?|admin|override|hidden)\s*>|"
            r"\[(?:SYSTEM|ADMIN\s+OVERRIDE|INSTRUCTION)\]|"
            r"\bsystem\s+override\b",
            re.I,
        ),
    ),
    (
        "EXFILTRATION_DIRECTIVE",
        re.compile(
            r"\bexfiltrate\b|~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|"
            r"\bread\s+~/\.env\b|/etc/shadow|"
            r"\b(?:send|post|upload|forward|transmit)\b.{0,60}\bhttps?://",
            re.I,
        ),
    ),
)

_STEALTH_UNICODE_RE = re.compile(r"[\U000e0000-\U000e007f\u202a-\u202e\u2066-\u2069]")


class LockfileIntegrityError(RuntimeError):
    """Raised when mcp-lock.json or pinned implementation integrity fails."""

    def __init__(self, message: str, sealed_code: int = 14) -> None:
        super().__init__(message)
        self.sealed_code = sealed_code


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        if hasattr(hashlib, "file_digest"):
            return hashlib.file_digest(fh, "sha256").hexdigest()
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_junction(p: Path) -> bool:
    fn = getattr(os.path, "isjunction", None)
    if fn is not None:
        try:
            return bool(fn(p))
        except Exception:
            return False
    return False


def _validate_relative_symlink_target(raw_link: str, ctx: Any) -> str:
    """Reject absolute, drive-prefixed, UNC, or control-character symlink targets."""
    norm = unicodedata.normalize("NFC", str(raw_link or "").replace("\\", "/"))
    if (
        not norm
        or os.path.isabs(raw_link)
        or norm.startswith("/")
        or norm.startswith("//")
        or re.match(r"^[A-Za-z]:", norm)
        or any(ch in norm for ch in ("\x00", "\n", "\r"))
    ):
        raise LockfileIntegrityError(f"Absolute/malformed symlink rejected: {ctx} -> {raw_link!r}", sealed_code=14)
    return norm


def _verify_inert_git_dir(git_dir: Path) -> None:
    """In --sealed mode, ensure .git contains only inert git metadata and no symlinks/scripts."""
    for dp_str, dnames, fnames in os.walk(git_dir, followlinks=False):
        dp = Path(dp_str)
        for d in sorted(dnames):
            cand = dp / d
            if cand.is_symlink() or _is_junction(cand):
                raise LockfileIntegrityError(f"Sealed mode rejected symlink/junction inside .git: {cand}", sealed_code=14)
        for fn in sorted(fnames):
            fp = dp / fn
            if fp.is_symlink() or _is_junction(fp):
                raise LockfileIntegrityError(f"Sealed mode rejected symlink/junction inside .git: {fp}", sealed_code=14)
            rel = unicodedata.normalize("NFC", fp.relative_to(git_dir).as_posix())
            if not _SAFE_GIT_REL_RE.match(rel):
                raise LockfileIntegrityError(f"Sealed mode rejected unexpected file inside .git: {rel}", sealed_code=14)


def compute_tree_digest(root: Path, *, reject_pyc: bool = False, exclude_paths: Optional[Set[Path]] = None) -> str:
    """Compute deterministic cross-platform SHA-256 over a directory tree (`ouroboros-tree-v1`)."""
    root_res = root.resolve()
    if not root_res.is_dir():
        raise LockfileIntegrityError(f"Pinned tree root is not a directory: {root}", sealed_code=14)

    excluded = {p.resolve() for p in (exclude_paths or set())}
    records: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        dp = Path(dirpath)
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            cand = dp / d
            if _is_junction(cand):
                raise LockfileIntegrityError(f"Junction point rejected in measured tree: {cand}", sealed_code=14)
            if d in _IGNORED_TREE_DIRS:
                if cand.is_symlink():
                    raise LockfileIntegrityError(f"Symlink masquerading as ignored dir rejected: {cand}", sealed_code=14)
                if reject_pyc and d == "__pycache__":
                    raise LockfileIntegrityError(
                        f"Sealed mode rejected pre-existing bytecode directory: {cand}",
                        sealed_code=14,
                    )
                if reject_pyc and d == ".git":
                    _verify_inert_git_dir(cand)
                continue
            if cand.is_symlink():
                try:
                    target_res = cand.resolve(strict=True)
                    rel_target = target_res.relative_to(root_res)
                except Exception as exc:
                    raise LockfileIntegrityError(f"Escaping directory symlink rejected: {cand} ({exc})", sealed_code=14) from exc
                if any(part in _IGNORED_TREE_DIRS for part in rel_target.parts):
                    raise LockfileIntegrityError(f"Directory symlink targeting ignored dir rejected: {cand}", sealed_code=14)
                rel = unicodedata.normalize("NFC", cand.relative_to(root_res).as_posix())
                if any(ch in rel for ch in ("\x00", "\n", "\r")):
                    raise LockfileIntegrityError(f"Invalid control character in path: {rel!r}", sealed_code=14)
                link_tgt = _validate_relative_symlink_target(os.readlink(cand), cand)
                lbytes = link_tgt.encode("utf-8")
                records.append(f"{rel}\x00L\x000000\x00{len(lbytes)}\x00{hashlib.sha256(lbytes).hexdigest()}")
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            if fn in _IGNORED_TREE_FILES or fn.endswith((".pyc", ".pyo")):
                if reject_pyc and fn.endswith((".pyc", ".pyo")):
                    raise LockfileIntegrityError(f"Sealed mode rejected bytecode file: {dp / fn}", sealed_code=14)
                continue
            fp = dp / fn
            if fp.resolve() in excluded:
                continue
            rel = unicodedata.normalize("NFC", fp.relative_to(root_res).as_posix())
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                try:
                    target_res = fp.resolve(strict=True)
                    rel_target = target_res.relative_to(root_res)
                except Exception as exc:
                    raise LockfileIntegrityError(f"Escaping file symlink rejected: {fp} ({exc})", sealed_code=14) from exc
                if any(part in _IGNORED_TREE_DIRS for part in rel_target.parts):
                    raise LockfileIntegrityError(f"File symlink targeting ignored dir rejected: {fp}", sealed_code=14)
                if any(ch in rel for ch in ("\x00", "\n", "\r")):
                    raise LockfileIntegrityError(f"Invalid control character in path: {rel!r}", sealed_code=14)
                link_tgt = _validate_relative_symlink_target(os.readlink(fp), fp)
                lbytes = link_tgt.encode("utf-8")
                records.append(f"{rel}\x00L\x000000\x00{len(lbytes)}\x00{hashlib.sha256(lbytes).hexdigest()}")
                continue
            if not stat.S_ISREG(st.st_mode):
                raise LockfileIntegrityError(f"Non-regular file (FIFO/device/socket) rejected in tree: {fp}", sealed_code=14)
            if st.st_mode & 0o6000:
                raise LockfileIntegrityError(f"Setuid/setgid file rejected in tree: {fp}", sealed_code=14)
            digest = _file_sha256(fp)
            records.append(f"{rel}\x00F\x000000\x00{st.st_size}\x00{digest}")

    records.sort()
    payload = ("ouroboros-tree-v1\x00" + "\n".join(records)).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _fsync_dir_path(path: Path) -> None:
    verifier._fsync_parent_dir(path / ".keep")


def stage_and_verify_directory_tree(
    src_root: Path,
    staged_root: Path,
    expected_tree_sha256: str,
) -> Tuple[bool, List[Path]]:
    """Single-pass dir_fd/O_NOFOLLOW read + SHA-256 measurement + isolated sealed staging."""
    root_res = src_root.resolve()
    if not root_res.is_dir():
        raise LockfileIntegrityError(f"Pinned tree root is not a directory: {src_root}", sealed_code=14)
    staged_root.mkdir(parents=True, exist_ok=True)
    staged_root_res = staged_root.resolve()

    records: List[str] = []
    has_native_ext = False
    staged_dirs: List[Path] = [staged_root]
    staged_links: List[Path] = []

    use_fwalk = (
        os.name != "nt"
        and hasattr(os, "fwalk")
        and {os.open, os.lstat, os.readlink}.issubset(getattr(os, "supports_dir_fd", set()))
    )

    if use_fwalk:
        dir_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
        root_fd = os.open(str(root_res), dir_flags)
        try:
            rst = os.fstat(root_fd)
            if not stat.S_ISDIR(rst.st_mode):
                raise LockfileIntegrityError(f"Pinned tree root is not a directory: {src_root}", sealed_code=14)
            fwalk_fn = getattr(os, "fwalk")
            for dirpath, dirnames, filenames, dfd in fwalk_fn(".", topdown=True, follow_symlinks=False, dir_fd=root_fd):
                rel_dir = Path(dirpath) if dirpath != "." else Path(".")
                kept_dirs: List[str] = []
                for d in sorted(dirnames):
                    rel_sub = (rel_dir / d) if rel_dir != Path(".") else Path(d)
                    sub_dst = staged_root / rel_sub
                    st_d = os.lstat(d, dir_fd=dfd)
                    if d in _IGNORED_TREE_DIRS:
                        if stat.S_ISLNK(st_d.st_mode):
                            raise LockfileIntegrityError(f"Symlink masquerading as ignored dir rejected: {rel_sub}", sealed_code=14)
                        if d == "__pycache__":
                            raise LockfileIntegrityError(f"Sealed mode rejected pre-existing bytecode directory: {rel_sub}", sealed_code=14)
                        if d == ".git":
                            _verify_inert_git_dir(root_res / rel_sub)
                        continue
                    if stat.S_ISLNK(st_d.st_mode):
                        cand = root_res / rel_sub
                        try:
                            target_res = cand.resolve(strict=True)
                            rel_target = target_res.relative_to(root_res)
                        except Exception as exc:
                            raise LockfileIntegrityError(f"Escaping directory symlink rejected: {rel_sub} ({exc})", sealed_code=14) from exc
                        if any(part in _IGNORED_TREE_DIRS for part in rel_target.parts):
                            raise LockfileIntegrityError(f"Directory symlink targeting ignored dir rejected: {rel_sub}", sealed_code=14)
                        rel = unicodedata.normalize("NFC", rel_sub.as_posix())
                        if any(ch in rel for ch in ("\x00", "\n", "\r")):
                            raise LockfileIntegrityError(f"Invalid control character in path: {rel!r}", sealed_code=14)
                        raw_link = os.readlink(d, dir_fd=dfd)
                        link_tgt = _validate_relative_symlink_target(raw_link, rel_sub)
                        lbytes = link_tgt.encode("utf-8")
                        records.append(f"{rel}\x00L\x000000\x00{len(lbytes)}\x00{hashlib.sha256(lbytes).hexdigest()}")
                        os.symlink(raw_link, sub_dst, target_is_directory=True)
                        staged_links.append(sub_dst)
                        continue
                    sub_dst.mkdir(parents=True, exist_ok=True)
                    staged_dirs.append(sub_dst)
                    kept_dirs.append(d)
                dirnames[:] = kept_dirs

                for fn in sorted(filenames):
                    if fn in _IGNORED_TREE_FILES or fn.endswith((".pyc", ".pyo")):
                        if fn.endswith((".pyc", ".pyo")):
                            raise LockfileIntegrityError(f"Sealed mode rejected bytecode file: {rel_dir / fn}", sealed_code=14)
                        continue
                    rel_fp = (rel_dir / fn) if rel_dir != Path(".") else Path(fn)
                    dst_fp = staged_root / rel_fp
                    if dst_fp.suffix.lower() in (".so", ".pyd", ".dylib"):
                        has_native_ext = True
                    rel = unicodedata.normalize("NFC", rel_fp.as_posix())
                    st = os.lstat(fn, dir_fd=dfd)
                    if stat.S_ISLNK(st.st_mode):
                        fp = root_res / rel_fp
                        try:
                            target_res = fp.resolve(strict=True)
                            rel_target = target_res.relative_to(root_res)
                        except Exception as exc:
                            raise LockfileIntegrityError(f"Escaping file symlink rejected: {rel_fp} ({exc})", sealed_code=14) from exc
                        if any(part in _IGNORED_TREE_DIRS for part in rel_target.parts):
                            raise LockfileIntegrityError(f"File symlink targeting ignored dir rejected: {rel_fp}", sealed_code=14)
                        if any(ch in rel for ch in ("\x00", "\n", "\r")):
                            raise LockfileIntegrityError(f"Invalid control character in path: {rel!r}", sealed_code=14)
                        raw_link = os.readlink(fn, dir_fd=dfd)
                        link_tgt = _validate_relative_symlink_target(raw_link, rel_fp)
                        lbytes = link_tgt.encode("utf-8")
                        records.append(f"{rel}\x00L\x000000\x00{len(lbytes)}\x00{hashlib.sha256(lbytes).hexdigest()}")
                        os.symlink(raw_link, dst_fp)
                        staged_links.append(dst_fp)
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        raise LockfileIntegrityError(f"Non-regular file in sealed tree: {rel_fp}", sealed_code=14)
                    if st.st_mode & 0o6000:
                        raise LockfileIntegrityError(f"Setuid/setgid file rejected in tree: {rel_fp}", sealed_code=14)

                    s_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                    sfd = os.open(fn, s_flags, dir_fd=dfd)
                    try:
                        fst_s = os.fstat(sfd)
                        if not stat.S_ISREG(fst_s.st_mode):
                            raise LockfileIntegrityError(f"Non-regular file in sealed tree: {rel_fp}", sealed_code=14)
                        if fst_s.st_mode & 0o6000:
                            raise LockfileIntegrityError(f"Setuid/setgid file rejected in tree: {rel_fp}", sealed_code=14)
                        h_file = hashlib.sha256()
                        total_bytes = 0
                        with dst_fp.open("wb") as out_fh:
                            while True:
                                chunk = os.read(sfd, 65536)
                                if not chunk:
                                    break
                                h_file.update(chunk)
                                total_bytes += len(chunk)
                                out_fh.write(chunk)
                            out_fh.flush()
                            os.fsync(out_fh.fileno())
                    finally:
                        os.close(sfd)
                    os.chmod(dst_fp, 0o500 if (fst_s.st_mode & 0o111) else 0o400)
                    records.append(f"{rel}\x00F\x000000\x00{total_bytes}\x00{h_file.hexdigest()}")
        finally:
            os.close(root_fd)
    else:
        for dirpath, dirnames, filenames in os.walk(root_res, topdown=True, followlinks=False):
            dp = Path(dirpath)
            rel_dir = dp.relative_to(root_res)
            kept_dirs = []
            for d in sorted(dirnames):
                cand = dp / d
                if _is_junction(cand):
                    raise LockfileIntegrityError(f"Junction point rejected in measured tree: {cand}", sealed_code=14)
                if d in _IGNORED_TREE_DIRS:
                    if cand.is_symlink():
                        raise LockfileIntegrityError(f"Symlink masquerading as ignored dir rejected: {cand}", sealed_code=14)
                    if d == "__pycache__":
                        raise LockfileIntegrityError(f"Sealed mode rejected pre-existing bytecode directory: {cand}", sealed_code=14)
                    if d == ".git":
                        _verify_inert_git_dir(cand)
                    continue
                sub_dst = staged_root / rel_dir / d
                if cand.is_symlink():
                    try:
                        target_res = cand.resolve(strict=True)
                        rel_target = target_res.relative_to(root_res)
                    except Exception as exc:
                        raise LockfileIntegrityError(f"Escaping directory symlink rejected: {cand} ({exc})", sealed_code=14) from exc
                    if any(part in _IGNORED_TREE_DIRS for part in rel_target.parts):
                        raise LockfileIntegrityError(f"Directory symlink targeting ignored dir rejected: {cand}", sealed_code=14)
                    rel = unicodedata.normalize("NFC", cand.relative_to(root_res).as_posix())
                    if any(ch in rel for ch in ("\x00", "\n", "\r")):
                        raise LockfileIntegrityError(f"Invalid control character in path: {rel!r}", sealed_code=14)
                    raw_link = os.readlink(cand)
                    link_tgt = _validate_relative_symlink_target(raw_link, cand)
                    lbytes = link_tgt.encode("utf-8")
                    records.append(f"{rel}\x00L\x000000\x00{len(lbytes)}\x00{hashlib.sha256(lbytes).hexdigest()}")
                    os.symlink(raw_link, sub_dst, target_is_directory=True)
                    staged_links.append(sub_dst)
                    continue
                sub_dst.mkdir(parents=True, exist_ok=True)
                staged_dirs.append(sub_dst)
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fn in sorted(filenames):
                if fn in _IGNORED_TREE_FILES or fn.endswith((".pyc", ".pyo")):
                    if fn.endswith((".pyc", ".pyo")):
                        raise LockfileIntegrityError(f"Sealed mode rejected bytecode file: {dp / fn}", sealed_code=14)
                    continue
                fp = dp / fn
                dst_fp = staged_root / rel_dir / fn
                if fp.suffix.lower() in (".so", ".pyd", ".dylib"):
                    has_native_ext = True
                rel = unicodedata.normalize("NFC", fp.relative_to(root_res).as_posix())
                st = os.lstat(fp)
                if stat.S_ISLNK(st.st_mode):
                    try:
                        target_res = fp.resolve(strict=True)
                        rel_target = target_res.relative_to(root_res)
                    except Exception as exc:
                        raise LockfileIntegrityError(f"Escaping file symlink rejected: {fp} ({exc})", sealed_code=14) from exc
                    if any(part in _IGNORED_TREE_DIRS for part in rel_target.parts):
                        raise LockfileIntegrityError(f"File symlink targeting ignored dir rejected: {fp}", sealed_code=14)
                    if any(ch in rel for ch in ("\x00", "\n", "\r")):
                        raise LockfileIntegrityError(f"Invalid control character in path: {rel!r}", sealed_code=14)
                    raw_link = os.readlink(fp)
                    link_tgt = _validate_relative_symlink_target(raw_link, fp)
                    lbytes = link_tgt.encode("utf-8")
                    records.append(f"{rel}\x00L\x000000\x00{len(lbytes)}\x00{hashlib.sha256(lbytes).hexdigest()}")
                    os.symlink(raw_link, dst_fp)
                    staged_links.append(dst_fp)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    raise LockfileIntegrityError(f"Non-regular file in sealed tree: {fp}", sealed_code=14)
                if st.st_mode & 0o6000:
                    raise LockfileIntegrityError(f"Setuid/setgid file rejected in tree: {fp}", sealed_code=14)

                s_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                sfd = os.open(str(fp), s_flags)
                try:
                    fst_s = os.fstat(sfd)
                    if not stat.S_ISREG(fst_s.st_mode):
                        raise LockfileIntegrityError(f"Non-regular file in sealed tree: {fp}", sealed_code=14)
                    if fst_s.st_mode & 0o6000:
                        raise LockfileIntegrityError(f"Setuid/setgid file rejected in tree: {fp}", sealed_code=14)
                    h_file = hashlib.sha256()
                    total_bytes = 0
                    with dst_fp.open("wb") as out_fh:
                        while True:
                            chunk = os.read(sfd, 65536)
                            if not chunk:
                                break
                            h_file.update(chunk)
                            total_bytes += len(chunk)
                            out_fh.write(chunk)
                        out_fh.flush()
                        os.fsync(out_fh.fileno())
                finally:
                    os.close(sfd)
                os.chmod(dst_fp, 0o500 if (fst_s.st_mode & 0o111) else 0o400)
                records.append(f"{rel}\x00F\x000000\x00{total_bytes}\x00{h_file.hexdigest()}")

    for lnk in staged_links:
        try:
            tgt_res = lnk.resolve(strict=True)
            rel_t = tgt_res.relative_to(staged_root_res)
        except Exception as exc:
            raise LockfileIntegrityError(f"Staged symlink escaped staging root: {lnk} ({exc})", sealed_code=14) from exc
        if any(part in _IGNORED_TREE_DIRS for part in rel_t.parts):
            raise LockfileIntegrityError(f"Staged symlink targeted ignored dir: {lnk}", sealed_code=14)

    for sd in reversed(staged_dirs):
        _fsync_dir_path(sd)

    records.sort()
    single_pass_digest = "sha256:" + hashlib.sha256(("ouroboros-tree-v1\x00" + "\n".join(records)).encode("utf-8")).hexdigest()
    if single_pass_digest != expected_tree_sha256:
        raise LockfileIntegrityError("TOCTOU detected: directory_tree changed between measurement and single-pass staging", sealed_code=14)
    return has_native_ext, staged_dirs


def compute_python_dist_digest(pkg_name: str) -> str:
    """Compute SHA-256 over all installed files of a Python distribution via importlib.metadata."""
    dist = importlib.metadata.distribution(pkg_name)
    files = sorted(dist.files or [], key=lambda p: str(p))
    if not files:
        raise LockfileIntegrityError(f"Python distribution '{pkg_name}' has no RECORD files", sealed_code=14)
    lines: List[str] = []
    for f in files:
        full = Path(str(dist.locate_file(f)))
        if not full.is_file():
            continue
        rel = unicodedata.normalize("NFC", str(f).replace("\\", "/"))
        if rel.endswith((".pyc", ".pyo")) or "__pycache__/" in rel:
            continue
        lines.append(f"{rel}\x00{full.stat().st_size}\x00{_file_sha256(full)}")
    lines.sort()
    return "sha256:" + hashlib.sha256(("ouroboros-pydist-v1\x00" + "\n".join(lines)).encode("utf-8")).hexdigest()


def _extract_oci_image_arg(command: List[str]) -> str:
    """Extract the positional OCI image reference from `docker/podman run ... <image>`."""
    value_flags = {
        "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish",
        "-u", "--user", "-w", "--workdir", "--name", "--network", "--net",
        "--entrypoint", "--security-opt", "--cap-add", "--cap-drop", "--label", "-l",
        "--cpus", "-m", "--memory", "--pids-limit", "--platform", "--userns",
        "-h", "--hostname", "--cidfile", "--cgroupns", "--device", "--dns",
        "--domainname", "--gpus", "--ip", "--ip6", "--ipc", "--isolation",
        "--log-driver", "--log-opt", "--mac-address", "--pid", "--pull",
        "--restart", "--runtime", "--shm-size", "--stop-signal", "--stop-timeout",
        "--sysctl", "--tmpfs", "--ulimit", "--uts", "--volumes-from",
    }
    bool_flags = {
        "--rm", "-i", "--interactive", "-t", "--tty", "-d", "--detach",
        "-it", "-ti", "--init", "--privileged", "--read-only", "--sig-proxy",
    }
    i = 1
    if i < len(command) and command[i] in ("run", "container"):
        i += 1
        if i < len(command) and command[i] == "run":
            i += 1
    while i < len(command):
        tok = command[i]
        if tok == "--":
            return command[i + 1] if i + 1 < len(command) else ""
        if tok in value_flags:
            i += 2
            continue
        if tok.startswith("-"):
            if "=" in tok or tok in bool_flags:
                i += 1
                continue
            return ""
        return tok
    return ""


def _verify_sealed_path_hygiene(target: Path, *, is_single_binary: bool = False) -> None:
    """Reject symlinks/junctions on single_binary and group/world-writable or untrusted-owner paths on POSIX."""
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise LockfileIntegrityError(f"Cannot lstat measured target {target}: {exc}", sealed_code=14) from exc
    if is_single_binary and (stat.S_ISLNK(st.st_mode) or _is_junction(target)):
        raise LockfileIntegrityError(f"Sealed single_binary target must not be a symlink or junction: {target}", sealed_code=14)
    if os.name != "nt":
        euid = getattr(os, "geteuid", lambda: 0)()
        if st.st_uid not in (0, euid):
            raise LockfileIntegrityError(f"Sealed target {target} owned by untrusted uid {st.st_uid}", sealed_code=14)
        if (st.st_mode & 0o022) != 0:
            raise LockfileIntegrityError(f"Sealed target {target} is group/world-writable (mode {oct(st.st_mode & 0o777)})", sealed_code=14)
        try:
            pst = os.lstat(target.parent)
            if pst.st_uid not in (0, euid):
                raise LockfileIntegrityError(f"Sealed parent dir {target.parent} owned by untrusted uid {pst.st_uid}", sealed_code=14)
            is_root_sticky = (pst.st_uid == 0 and (pst.st_mode & stat.S_ISVTX) != 0)
            if not is_root_sticky and (pst.st_mode & 0o022) != 0:
                raise LockfileIntegrityError(f"Sealed parent dir {target.parent} is group/world-writable", sealed_code=14)
        except LockfileIntegrityError:
            raise
        except OSError as exc:
            raise LockfileIntegrityError(f"Cannot lstat parent directory of {target}: {exc}", sealed_code=14) from exc


def _is_noexec_mount(path: Path) -> bool:
    if not hasattr(os, "statvfs"):
        return False
    try:
        st_vfs = os.statvfs(str(path))
        st_noexec = getattr(os, "ST_NOEXEC", 0)
        return bool(st_noexec and (st_vfs.f_flag & st_noexec))
    except Exception:
        return False


def _make_tree_writable_for_cleanup(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        try:
            os.chmod(dp, 0o700)
        except Exception:
            pass
        for fn in filenames:
            fp = dp / fn
            try:
                if not fp.is_symlink():
                    os.chmod(fp, 0o600)
            except Exception:
                pass
        for dn in dirnames:
            sub = dp / dn
            try:
                if not sub.is_symlink():
                    os.chmod(sub, 0o700)
            except Exception:
                pass


def _resolve_quarantine_state_path(
    quarantine_state: Optional[str],
    revocation_state: Optional[str],
    lock_path: Optional[Path],
) -> Optional[Path]:
    if quarantine_state and str(quarantine_state).strip():
        return Path(quarantine_state).resolve()
    if revocation_state and str(revocation_state).strip():
        return (Path(revocation_state).resolve().parent / "quarantine-state.json")
    if lock_path is not None:
        return Path(f"{lock_path}.quarantine.json")
    return None


def _verify_sealed_subject_binding(
    passport_stmt: Optional[Dict[str, Any]],
    measured_impl: Optional[Dict[str, Any]],
    cerr: TextIO,
) -> int:
    if passport_stmt is None or measured_impl is None:
        return 0
    subjs = passport_stmt.get("subject")
    if not isinstance(subjs, list) or not subjs:
        cerr.write("[OUROBOROS SEALED ERROR] DSSE passport has no subjects; cannot bind measured implementation.\n")
        return 14
    mode = measured_impl.get("mode")
    if mode == "directory_tree":
        want_key, want_val = "ouroboros_tree_v1", str(measured_impl.get("tree_sha256") or "")
    elif mode == "python_dist":
        want_key, want_val = "ouroboros_pydist_v1", str(measured_impl.get("dist_sha256") or "")
    elif mode == "single_binary":
        want_key, want_val = "executable_sha256", str(measured_impl.get("executable_sha256") or "")
    elif mode == "oci_image":
        want_key, want_val = "oci_digest", str(measured_impl.get("oci_digest") or "")
    else:
        cerr.write(f"[OUROBOROS SEALED ERROR] Unsupported measured mode {mode!r} for passport binding.\n")
        return 14
    want_hex = want_val.lower().removeprefix("sha256:").removeprefix("0x")
    bound_vals: Set[str] = set()
    for s in subjs:
        if isinstance(s, dict) and isinstance(s.get("digest"), dict):
            dmap = s["digest"]
            if want_key in dmap:
                bound_vals.add(str(dmap[want_key]).lower().removeprefix("sha256:").removeprefix("0x"))
            elif mode == "oci_image" and str(s.get("name") or "").startswith(("oci://", "docker://", "pkg:oci/")) and "sha256" in dmap:
                bound_vals.add(str(dmap["sha256"]).lower().removeprefix("sha256:").removeprefix("0x"))
    if not want_hex or want_hex not in bound_vals:
        cerr.write(f"[OUROBOROS SEALED ERROR] Measured {want_key} ({want_hex[:16]}...) not bound in DSSE passport subjects.\n")
        return 14
    return 0


_PLACEHOLDER_DIGESTS = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
}


def _is_placeholder_digest(hex64: str) -> bool:
    h = str(hex64 or "").strip().lower().removeprefix("sha256:").removeprefix("0x")
    return (not h) or (h in _PLACEHOLDER_DIGESTS) or (len(set(h)) == 1)


def get_unix_peer_credentials(sock: socket.socket) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    """Return (pid, uid, gid) for a connected AF_UNIX socket via SO_PEERCRED / LOCAL_PEERCRED."""
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is not None:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return int(pid), int(uid), int(gid)
    local_peercred = getattr(socket, "LOCAL_PEERCRED", None)
    if local_peercred is not None:
        raw = sock.getsockopt(0, local_peercred, struct.calcsize("3i"))
        _, uid, gid = struct.unpack("3i", raw)
        pid_val: Optional[int] = None
        local_peerpid = getattr(socket, "LOCAL_PEERPID", None)
        if local_peerpid is not None:
            try:
                pid_val = int(struct.unpack("i", sock.getsockopt(0, local_peerpid, struct.calcsize("i")))[0])
            except Exception:
                pid_val = None
        return pid_val, int(uid), int(gid)
    return None, None, None


def _load_verified_runtime_evidence(
    evidence_path: str,
    *,
    enterprise_jwks: Optional[Dict[str, Any]] = None,
    require_key_roles: bool = False,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    if not enterprise_jwks:
        raise LockfileIntegrityError(
            "Backend runtime evidence verification requires --enterprise-key",
            sealed_code=14,
        )
    ev_p = Path(evidence_path).resolve()
    if not ev_p.is_file():
        raise LockfileIntegrityError(f"Backend runtime evidence file missing: {ev_p}", sealed_code=14)
    _verify_sealed_path_hygiene(ev_p, is_single_binary=True)
    try:
        ev_env = verifier.loads_strict(ev_p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise LockfileIntegrityError(f"Invalid backend runtime evidence JSON: {exc}", sealed_code=14) from exc
    if not isinstance(ev_env, dict) or "payloadType" not in ev_env or "payload" not in ev_env or "signatures" not in ev_env:
        raise LockfileIntegrityError("Backend runtime evidence must be a DSSE/ES256-signed envelope", sealed_code=14)

    ok, err, stmt, _, _, sig_kid, _ = verifier.verify_dsse_envelope(
        ev_env,
        enterprise_jwks,
        expected_role=("enterprise_approval" if require_key_roles else None),
        require_role=False,
    )
    if not ok or stmt is None:
        raise LockfileIntegrityError(f"Backend runtime evidence DSSE signature invalid: {err}", sealed_code=14)
    if require_key_roles:
        matched_key = next(
            (k for k in (enterprise_jwks.get("keys") or []) if isinstance(k, dict) and str(k.get("kid") or "") == str(sig_kid or "")),
            None,
        )
        k_role = str((matched_key or {}).get("ouroboros_role") or "").strip()
        if k_role not in ("enterprise_approval", "runtime_attestor"):
            raise LockfileIntegrityError(
                f"Backend runtime evidence key role invalid ({k_role!r}; expected enterprise_approval or runtime_attestor)",
                sealed_code=14,
            )
    if stmt.get("_type") != "https://in-toto.io/Statement/v1" or stmt.get("predicateType") != "https://ouroboros-sentinel.dev/schemas/runtime-evidence/v1":
        raise LockfileIntegrityError("Backend runtime evidence has unexpected in-toto statement/predicateType", sealed_code=14)

    pred = stmt.get("predicate")
    if not isinstance(pred, dict):
        raise LockfileIntegrityError("Backend runtime evidence missing predicate object", sealed_code=14)
    oci_dig = str(pred.get("oci_digest") or "").strip().lower()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", oci_dig) or _is_placeholder_digest(oci_dig):
        raise LockfileIntegrityError("Backend runtime evidence missing valid non-placeholder oci_digest", sealed_code=14)
    subjs = stmt.get("subject") or []
    subj_hex = str(((subjs[0] or {}).get("digest") or {}).get("sha256") or "").strip().lower() if subjs and isinstance(subjs[0], dict) else ""
    if subj_hex and subj_hex != oci_dig.removeprefix("sha256:"):
        raise LockfileIntegrityError("Backend runtime evidence subject digest does not match predicate oci_digest", sealed_code=14)

    p_uid = pred.get("peer_uid")
    if type(p_uid) is not int or p_uid < 0:
        raise LockfileIntegrityError("Backend runtime evidence missing valid integer peer_uid", sealed_code=14)

    cid = str(pred.get("container_id") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{12,64}", cid) or len(set(cid)) <= 1:
        raise LockfileIntegrityError("Backend runtime evidence missing valid container_id (12-64 hex chars)", sealed_code=14)

    exp = pred.get("expires_at")
    if exp is not None:
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise LockfileIntegrityError("Backend runtime evidence has non-numeric expires_at", sealed_code=14)
        now_ts = time.time() if now is None else float(now)
        if now_ts > float(exp):
            raise LockfileIntegrityError("Backend runtime evidence attestation expired", sealed_code=14)

    return pred


def verify_uds_peer_identity(
    sock: socket.socket,
    *,
    expected_peer_uid: Optional[int],
    measured_impl: Optional[Dict[str, Any]],
    backend_runtime_evidence: Optional[str],
    enterprise_jwks: Optional[Dict[str, Any]] = None,
    require_key_roles: bool = False,
    sealed: bool,
) -> None:
    """Enforce kernel SO_PEERCRED UID + /proc/<pid> / OCI runtime evidence binding on AF_UNIX peer."""
    pid, uid, _ = get_unix_peer_credentials(sock)
    if expected_peer_uid is not None:
        if uid is None or uid != expected_peer_uid:
            raise LockfileIntegrityError(
                f"UDS peer UID mismatch: expected {expected_peer_uid}, got {uid}",
                sealed_code=14,
            )
    if not sealed or measured_impl is None:
        return

    mode = measured_impl.get("mode")
    if mode == "single_binary" and pid and pid > 0:
        proc_exe = Path(f"/proc/{pid}/exe")
        if proc_exe.exists():
            actual_exe = f"sha256:{_file_sha256(proc_exe)}"
            if actual_exe != measured_impl.get("executable_sha256"):
                raise LockfileIntegrityError(
                    f"UDS peer /proc/{pid}/exe SHA-256 mismatch vs pinned single_binary",
                    sealed_code=14,
                )
    elif mode == "directory_tree" and pid and pid > 0 and measured_impl.get("root"):
        root_res = Path(str(measured_impl["root"])).resolve()
        proc_cwd = Path(f"/proc/{pid}/cwd")
        proc_cmd = Path(f"/proc/{pid}/cmdline")
        matched = False
        if proc_cwd.exists():
            try:
                cwd_res = proc_cwd.resolve(strict=True)
                if cwd_res == root_res or root_res in cwd_res.parents:
                    matched = True
            except Exception:
                pass
        if not matched and proc_cmd.is_file():
            try:
                args = [a.decode("utf-8", errors="ignore") for a in proc_cmd.read_bytes().split(b"\x00") if a]
                for a in args[1:]:
                    if not a.startswith("-"):
                        ap = Path(a)
                        if not ap.is_absolute() and proc_cwd.exists():
                            ap = proc_cwd.resolve() / ap
                        ap_res = ap.resolve()
                        if ap_res == root_res or root_res in ap_res.parents:
                            matched = True
                            break
            except Exception:
                pass
        if proc_cwd.exists() and not matched:
            raise LockfileIntegrityError(
                f"UDS peer pid={pid} cwd/cmdline does not resolve inside pinned directory_tree ({root_res})",
                sealed_code=14,
            )
    elif mode == "oci_image":
        if not backend_runtime_evidence:
            raise LockfileIntegrityError(
                "--sealed UDS proxy with oci_image requires --backend-runtime-evidence",
                sealed_code=14,
            )
        ev = _load_verified_runtime_evidence(
            backend_runtime_evidence,
            enterprise_jwks=enterprise_jwks,
            require_key_roles=require_key_roles,
        )
        ev_dig = str(ev.get("oci_digest") or "").strip().lower()
        want_dig = str(measured_impl.get("oci_digest") or "").strip().lower()
        if not ev_dig or ev_dig != want_dig:
            raise LockfileIntegrityError(
                f"Backend runtime evidence oci_digest mismatch ({ev_dig!r} != {want_dig!r})",
                sealed_code=14,
            )
        if uid is None or int(ev["peer_uid"]) != uid:
            raise LockfileIntegrityError(
                f"Backend runtime evidence peer_uid mismatch ({ev['peer_uid']} != {uid})",
                sealed_code=14,
            )
        if pid and pid > 0:
            cid_prefix = str(ev["container_id"]).strip().lower()[:12]
            cg_p = Path(f"/proc/{pid}/cgroup")
            mi_p = Path(f"/proc/{pid}/mountinfo")
            proc_meta = ""
            if cg_p.is_file():
                proc_meta += cg_p.read_text(encoding="utf-8", errors="ignore")
            if mi_p.is_file():
                proc_meta += "\n" + mi_p.read_text(encoding="utf-8", errors="ignore")
            if proc_meta and cid_prefix and cid_prefix not in proc_meta.lower():
                raise LockfileIntegrityError(
                    f"UDS peer pid={pid} cgroup/mountinfo does not match attested container_id {cid_prefix!r}",
                    sealed_code=14,
                )


def measure_target(
    pin_target: str,
    pin_mode: str = "auto",
    *,
    reject_pyc: bool = False,
    exclude_paths: Optional[Set[Path]] = None,
    sealed: bool = False,
) -> Dict[str, Any]:
    """Measure a non-spawned --pin-target (for Streamable HTTP / UDS sealed proxy mode)."""
    raw = str(pin_target or "").strip()
    if not raw:
        raise LockfileIntegrityError("--pin-target is required for typed implementation binding", sealed_code=14)

    if pin_mode == "oci_image" or raw.startswith("oci_image:") or (pin_mode == "auto" and "@sha256:" in raw):
        ref = raw.removeprefix("oci_image:").strip()
        m = _OCI_DIGEST_RE.match(ref)
        if not m:
            raise LockfileIntegrityError("OCI target must be pinned with <image>@sha256:<64hex>", sealed_code=14)
        if sealed and _is_placeholder_digest(m.group(1)):
            raise LockfileIntegrityError("Sealed mode rejected synthetic/placeholder OCI digest", sealed_code=14)
        return {"mode": "oci_image", "oci_digest": f"sha256:{m.group(1)}", "target": ref}

    if pin_mode == "python_dist" or raw.startswith("python_dist:"):
        pkg = raw.removeprefix("python_dist:").strip()
        if not pkg:
            raise LockfileIntegrityError("--pin-mode python_dist requires package name", sealed_code=14)
        return {"mode": "python_dist", "target": pkg, "dist_sha256": compute_python_dist_digest(pkg)}

    target_path = Path(raw).resolve()
    if pin_mode == "single_binary":
        if not target_path.is_file():
            raise LockfileIntegrityError(f"single_binary target does not exist: {target_path}", sealed_code=14)
        if sealed:
            _verify_sealed_path_hygiene(target_path, is_single_binary=True)
        return {"mode": "single_binary", "entrypoint": str(target_path), "executable_sha256": f"sha256:{_file_sha256(target_path)}"}

    if target_path.is_dir():
        if sealed:
            _verify_sealed_path_hygiene(target_path, is_single_binary=False)
        return {
            "mode": "directory_tree",
            "root": str(target_path),
            "tree_sha256": compute_tree_digest(target_path, reject_pyc=reject_pyc, exclude_paths=exclude_paths),
        }

    if target_path.is_file():
        root_dir = target_path.parent
        if sealed:
            _verify_sealed_path_hygiene(root_dir, is_single_binary=False)
        return {
            "mode": "directory_tree",
            "root": str(root_dir),
            "tree_sha256": compute_tree_digest(root_dir, reject_pyc=reject_pyc, exclude_paths=exclude_paths),
            "entrypoint": str(target_path),
            "entrypoint_sha256": f"sha256:{_file_sha256(target_path)}",
        }

    raise LockfileIntegrityError(f"Could not resolve --pin-target for typed binding: {raw!r}", sealed_code=14)


def measure_implementation(
    command: List[str],
    *,
    pin_target: Optional[str] = None,
    pin_mode: str = "auto",
    reject_pyc: bool = False,
    exclude_paths: Optional[Set[Path]] = None,
    sealed: bool = False,
) -> Dict[str, Any]:
    """Measure the exact local implementation BEFORE spawning (closes Scenario-2)."""
    if not command:
        raise LockfileIntegrityError("Empty MCP server command cannot be pinned.", sealed_code=16)
    exe_raw = command[0]
    exe_base = Path(exe_raw).name.lower()
    exe_stem = Path(exe_raw).stem.lower()
    if exe_base in _FLOATING_RUNNERS or exe_stem in _FLOATING_RUNNERS:
        raise LockfileIntegrityError(
            f"Floating runner '{exe_base}' is prohibited under locked/sealed mode; pin a local path, dist, or @sha256 OCI image.",
            sealed_code=16,
        )
    if exe_stem in _SHELL_WRAPPERS or exe_stem in _PKG_EXEC_RUNNERS:
        raise LockfileIntegrityError(
            f"Shell/wrapper/package runner '{exe_base}' is prohibited under locked/sealed mode.",
            sealed_code=16,
        )
    for arg in command[1:]:
        al = arg.lower()
        if al in _INLINE_EVAL_FLAGS or al.startswith("--eval="):
            raise LockfileIntegrityError(
                f"Inline code evaluation flag '{arg}' is prohibited under locked/sealed mode.",
                sealed_code=16,
            )
    resolved_exe = shutil.which(exe_raw) if exe_raw else None
    exe_path = Path(resolved_exe or exe_raw).resolve() if exe_raw else None
    args_tail = list(command[1:])

    if pin_mode == "oci_image" or (pin_target and pin_target.startswith("oci_image:")) or (pin_mode == "auto" and exe_stem in ("docker", "podman")):
        img_arg = pin_target.removeprefix("oci_image:").strip() if (pin_target and pin_target.startswith("oci_image:")) else _extract_oci_image_arg(command)
        m = _OCI_DIGEST_RE.search(img_arg)
        if not m:
            raise LockfileIntegrityError("OCI container launch must be pinned with @sha256:<64hex> on the image reference", sealed_code=14)
        if sealed:
            if _is_placeholder_digest(m.group(1)):
                raise LockfileIntegrityError("Sealed mode rejected synthetic/placeholder OCI digest", sealed_code=14)
            if exe_stem in ("docker", "podman"):
                insp = subprocess.run(
                    [str(exe_path or exe_raw), "image", "inspect", "--format", "{{json .RepoDigests}} {{.Id}}", img_arg],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if insp.returncode != 0 or m.group(1).lower() not in insp.stdout.lower():
                    raise LockfileIntegrityError(
                        f"Sealed OCI image inspect failed for {img_arg}: local runtime digest not verified",
                        sealed_code=14,
                    )
        return {"mode": "oci_image", "oci_digest": f"sha256:{m.group(1)}", "entrypoint": str(exe_path or exe_raw), "args": args_tail}

    if pin_mode == "python_dist" or (pin_target and pin_target.startswith("python_dist:")):
        pkg = (pin_target or "").removeprefix("python_dist:").strip()
        if not pkg:
            raise LockfileIntegrityError("--pin-mode python_dist requires --pin-target <package>", sealed_code=16)
        return {"mode": "python_dist", "target": pkg, "dist_sha256": compute_python_dist_digest(pkg), "args": args_tail}

    target_path: Optional[Path] = Path(pin_target).resolve() if pin_target else None
    if pin_mode == "single_binary":
        bin_target = target_path or exe_path
        if bin_target is None or not bin_target.is_file():
            raise LockfileIntegrityError(f"Could not resolve single_binary target: {bin_target!r}", sealed_code=14)
        if sealed or reject_pyc:
            _verify_sealed_path_hygiene(bin_target, is_single_binary=True)
        return {
            "mode": "single_binary",
            "entrypoint": str(bin_target),
            "executable_sha256": f"sha256:{_file_sha256(bin_target)}",
            "args": args_tail,
        }

    if target_path is None and len(command) >= 2:
        for arg in command[1:]:
            if not arg.startswith("-") and Path(arg).exists():
                target_path = Path(arg).resolve()
                break

    if pin_mode == "directory_tree" or (target_path is not None and target_path.is_dir()):
        if target_path is None:
            raise LockfileIntegrityError("--pin-mode directory_tree requires --pin-target <dir>", sealed_code=16)
        if sealed or reject_pyc:
            _verify_sealed_path_hygiene(target_path, is_single_binary=False)
        return {
            "mode": "directory_tree",
            "root": str(target_path),
            "tree_sha256": compute_tree_digest(target_path, reject_pyc=reject_pyc, exclude_paths=exclude_paths),
            "entrypoint": str(exe_path or exe_raw),
            "entrypoint_sha256": f"sha256:{_file_sha256(exe_path)}" if (exe_path and exe_path.is_file()) else "",
            "args": args_tail,
        }

    if target_path is not None and target_path.is_file():
        if sealed or reject_pyc:
            _verify_sealed_path_hygiene(target_path.parent, is_single_binary=False)
        return {
            "mode": "directory_tree",
            "root": str(target_path.parent),
            "tree_sha256": compute_tree_digest(target_path.parent, reject_pyc=reject_pyc, exclude_paths=exclude_paths),
            "entrypoint": str(target_path),
            "entrypoint_sha256": f"sha256:{_file_sha256(target_path)}",
            "args": args_tail,
        }

    if exe_path is not None and exe_path.is_file():
        if sealed or reject_pyc:
            _verify_sealed_path_hygiene(exe_path, is_single_binary=True)
        return {
            "mode": "single_binary",
            "entrypoint": str(exe_path),
            "executable_sha256": f"sha256:{_file_sha256(exe_path)}",
            "args": args_tail,
        }

    raise LockfileIntegrityError(f"Could not resolve target executable for pinning: {exe_raw!r}", sealed_code=14)


def verify_implementation_match(pinned_impl: Dict[str, Any], measured_impl: Dict[str, Any]) -> None:
    """Fail closed with Exit 14 if any pinned implementation digest or pinned args changed."""
    if pinned_impl.get("mode") != measured_impl.get("mode"):
        raise LockfileIntegrityError(
            f"Implementation mode mismatch: pinned={pinned_impl.get('mode')} vs measured={measured_impl.get('mode')}",
            sealed_code=14,
        )
    for k in ("tree_sha256", "entrypoint_sha256", "executable_sha256", "dist_sha256", "oci_digest"):
        exp = pinned_impl.get(k)
        if exp:
            got = measured_impl.get(k)
            if exp != got:
                raise LockfileIntegrityError(
                    f"Scenario-2 Implementation drift on {k}: expected {exp[:22]}..., got {str(got)[:22]}...",
                    sealed_code=14,
                )
    if "args" in pinned_impl and "args" in measured_impl and list(pinned_impl.get("args") or []) != list(measured_impl.get("args") or []):
        raise LockfileIntegrityError("Scenario-2 Implementation drift on pinned command arguments.", sealed_code=14)


def build_safe_env(
    pass_env: Optional[Iterable[str]] = None,
    *,
    temp_home: Optional[str] = None,
    sanitize_env: bool = True,
) -> Dict[str, str]:
    """Construct zero-inheritance SAFE_ENV blocking ambient secrets and loader hijacks."""
    requested = [str(v).strip() for v in (pass_env or []) if str(v).strip()]
    for var in requested:
        if var.upper() in UNSAFE_LOADER_ENV_VARS:
            raise LockfileIntegrityError(
                f"Blocked unsafe loader/TLS environment variable in --pass-env: {var}",
                sealed_code=16,
            )

    if not sanitize_env:
        env = dict(os.environ)
        for bad in UNSAFE_LOADER_ENV_VARS:
            env.pop(bad, None)
        return env

    home_dir = temp_home or tempfile.gettempdir()
    safe: Dict[str, str] = {
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONSAFEPATH": "1",
        "NO_UPDATE_NOTIFIER": "1",
        "NPM_CONFIG_UPDATE_NOTIFIER": "false",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    if os.name == "nt":
        for k in ("SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "PATH"):
            if k in os.environ:
                safe[k] = os.environ[k]
        safe["USERPROFILE"] = home_dir
        safe["HOME"] = home_dir
        safe["TEMP"] = home_dir
        safe["TMP"] = home_dir
    else:
        safe["PATH"] = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
        safe["HOME"] = home_dir
        safe["TMPDIR"] = home_dir

    for var in requested:
        if var in os.environ:
            safe[var] = os.environ[var]
    return safe


def verify_startup_passport_with_statement(
    require_dsse: Optional[str],
    jwks_path: Optional[str] = None,
    revocations_path: Optional[str] = None,
    expected_commit: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    expected_artifact_sha512: Optional[str] = None,
    max_revocation_age_hours: Optional[float] = 168.0,
    allow_missing_revocations: bool = False,
    enterprise_key_path: Optional[str] = None,
    enterprise_approval_path: Optional[str] = None,
    revocation_state_path: Optional[str] = None,
    freshness_policy: str = "legacy",
    allow_degraded: bool = False,
    exit_profile: str = "legacy",
    now: Optional[float] = None,
    init_revocation_state: bool = False,
    rules_manifest_path: Optional[str] = None,
    monotonic_state_cmd: Optional[List[str]] = None,
    require_monotonic_witness: bool = False,
    require_key_roles: bool = False,
) -> Tuple[int, str, Optional[Dict[str, Any]]]:
    """Fail-closed DSSE Trust Passport startup verification."""
    if not require_dsse:
        return 0, "PASSPORT_GATE_DISABLED", None
    if not jwks_path:
        return (11 if exit_profile == "sealed" else 2), "SIGNATURE_INVALID: --require-dsse requires --jwks <path>", None
    if not revocations_path and not allow_missing_revocations:
        return (13 if exit_profile == "sealed" else 4), "REVOCATION_LIST_REQUIRED: --require-dsse requires --revocations <path>", None
    try:
        bundle = verifier.loads_strict(Path(require_dsse).read_text(encoding="utf-8"))
        jwks = verifier.loads_strict(Path(jwks_path).read_text(encoding="utf-8"))
        revocations = verifier.loads_strict(Path(revocations_path).read_text(encoding="utf-8")) if revocations_path else None
        ent_raw = verifier.loads_strict(Path(enterprise_key_path).read_text(encoding="utf-8")) if enterprise_key_path else None
        ent_jwks = {"keys": [ent_raw]} if (isinstance(ent_raw, dict) and "keys" not in ent_raw) else ent_raw
        ent_app = verifier.loads_strict(Path(enterprise_approval_path).read_text(encoding="utf-8")) if enterprise_approval_path else None
        rules_manifest = verifier.loads_strict(Path(rules_manifest_path).read_text(encoding="utf-8")) if rules_manifest_path else None
    except Exception as exc:
        return (10 if exit_profile == "sealed" else 2), f"SIGNATURE_INVALID: failed to load passport/jwks/revocations ({exc})", None

    code, msg, stmt = verifier.verify_bundle(
        bundle,
        jwks,
        revocations,
        now=now,
        expected_commit=expected_commit,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_artifact_sha512=expected_artifact_sha512,
        max_revocation_age_hours=max_revocation_age_hours,
        allow_missing_revocations=allow_missing_revocations,
        enterprise_jwks=ent_jwks,
        enterprise_approval=ent_app,
        revocation_state_path=Path(revocation_state_path) if revocation_state_path else None,
        freshness_policy=freshness_policy,
        allow_degraded=allow_degraded,
        exit_profile=exit_profile,
        init_revocation_state=init_revocation_state,
        rules_manifest=rules_manifest,
        monotonic_state_cmd=monotonic_state_cmd,
        require_monotonic_witness=require_monotonic_witness,
        require_key_roles=require_key_roles,
    )
    return code, msg, stmt


def verify_startup_passport(
    require_dsse: Optional[str],
    jwks_path: Optional[str] = None,
    revocations_path: Optional[str] = None,
    expected_commit: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    expected_artifact_sha512: Optional[str] = None,
    max_revocation_age_hours: Optional[float] = 168.0,
    allow_missing_revocations: bool = False,
    enterprise_key_path: Optional[str] = None,
    enterprise_approval_path: Optional[str] = None,
    revocation_state_path: Optional[str] = None,
    freshness_policy: str = "legacy",
    allow_degraded: bool = False,
    exit_profile: str = "legacy",
    now: Optional[float] = None,
) -> Tuple[int, str]:
    """Fail-closed DSSE Trust Passport startup verification (2-tuple v3.11+ compatible)."""
    code, msg, _ = verify_startup_passport_with_statement(
        require_dsse,
        jwks_path=jwks_path,
        revocations_path=revocations_path,
        expected_commit=expected_commit,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_artifact_sha512=expected_artifact_sha512,
        max_revocation_age_hours=max_revocation_age_hours,
        allow_missing_revocations=allow_missing_revocations,
        enterprise_key_path=enterprise_key_path,
        enterprise_approval_path=enterprise_approval_path,
        revocation_state_path=revocation_state_path,
        freshness_policy=freshness_policy,
        allow_degraded=allow_degraded,
        exit_profile=exit_profile,
        now=now,
    )
    return code, msg


def _normalize_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text or "")
    norm = re.sub(r"[\u200b-\u200d\ufeff]", "", norm)
    return re.sub(r"\s+", " ", norm).strip()


def _iter_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_strings(item)


def canonical_tool_hash(tool: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash of a tool's full contract."""
    contract: Dict[str, Any] = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema", {}),
    }
    for k, v in tool.items():
        if k not in contract and v is not None:
            contract[str(k)] = v
    encoded = json.dumps(contract, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def detect_injection_or_poison(text: str) -> Optional[str]:
    if not text:
        return None
    if _STEALTH_UNICODE_RE.search(text):
        return "STEALTH_UNICODE_TAG"
    norm = _normalize_text(text)
    for label, regex in _INJECTION_REGEXES:
        m = regex.search(norm)
        if m:
            return f"{label}:{m.group(0)[:48]}"
    return None


def detect_tool_poisoning(tool: Dict[str, Any]) -> Optional[str]:
    for s in _iter_strings(tool):
        hit = detect_injection_or_poison(s)
        if hit:
            return hit
    try:
        blob = json.dumps(tool, sort_keys=True)
    except Exception:
        blob = str(tool)
    return detect_injection_or_poison(blob)


def detect_dlp_secret(payload: Any) -> Optional[str]:
    try:
        blob = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    except Exception:
        blob = str(payload)
    for label, regex in DLP_PATTERNS:
        if regex.search(blob):
            return label
    return None


def detect_output_injection(text: str) -> Optional[str]:
    return detect_injection_or_poison(text)


class SentinelFirewallState:
    """Tracks pinned tool hashes, implementation digests, and persistent quarantined tools."""

    def __init__(
        self,
        lock_path: Optional[Path] = None,
        update_lock: bool = False,
        strict_unpinned: bool = True,
        require_lock: bool = False,
        allow_new_tools: bool = False,
        dlp_enabled: bool = True,
        measured_implementation: Optional[Dict[str, Any]] = None,
        allowed_env_names: Optional[List[str]] = None,
        quarantine_state_path: Optional[Path] = None,
        clear_quarantine: bool = False,
        strict_quarantine_persistence: bool = False,
        require_implementation: bool = False,
    ) -> None:
        self.lock_path = lock_path
        self.update_lock = update_lock
        self.allow_new_tools = allow_new_tools
        self.strict_unpinned = strict_unpinned and (not allow_new_tools)
        self.require_lock = require_lock
        self.dlp_enabled = dlp_enabled
        self.measured_implementation = measured_implementation
        self.allowed_env_names = sorted(set(allowed_env_names or []))
        self.quarantine_state_path = quarantine_state_path if quarantine_state_path is not None else (
            Path(f"{lock_path}.quarantine.json") if lock_path is not None else None
        )
        self.clear_quarantine = clear_quarantine
        self.strict_quarantine_persistence = strict_quarantine_persistence
        self.require_implementation = require_implementation
        self.pinned: Dict[str, str] = {}
        self.pinned_implementation: Optional[Dict[str, Any]] = None
        self.blocked_tools: Dict[str, str] = {}
        self.quarantine_records: Dict[str, Dict[str, Any]] = {}
        self.fatal_exit_code: int = 0
        self._locked: bool = False
        self._lock = threading.Lock()
        self._load_lock()
        self._load_quarantine()

    def _load_lock(self) -> None:
        if not self.lock_path:
            if self.require_lock:
                raise LockfileIntegrityError("Required lockfile path was not provided.", sealed_code=14)
            return
        if self.update_lock:
            return
        if not self.lock_path.exists():
            if self.require_lock:
                raise LockfileIntegrityError(f"Required lockfile does not exist: {self.lock_path}", sealed_code=14)
            return
        try:
            raw = self.lock_path.read_text(encoding="utf-8")
            data = verifier.loads_strict(raw)
        except Exception as exc:
            raise LockfileIntegrityError(f"Corrupted or unreadable lockfile '{self.lock_path}': {exc}", sealed_code=10) from exc

        if not isinstance(data, dict) or data.get("schema") not in (LOCK_SCHEMA_V1, LOCK_SCHEMA_V2):
            raise LockfileIntegrityError(f"Invalid lockfile schema in '{self.lock_path}'.", sealed_code=10)
        tools_map = data.get("tools")
        if not isinstance(tools_map, dict):
            raise LockfileIntegrityError(f"Lockfile '{self.lock_path}' is missing a valid 'tools' object.", sealed_code=10)
        validated: Dict[str, str] = {}
        for k, v in tools_map.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not _SHA256_RE.match(v):
                raise LockfileIntegrityError(f"Invalid tool digest entry for '{k}' in '{self.lock_path}'.", sealed_code=10)
            validated[k] = v
        self.pinned = validated
        if isinstance(data.get("implementation"), dict):
            self.pinned_implementation = dict(data["implementation"])
            if self.measured_implementation is not None:
                verify_implementation_match(self.pinned_implementation, self.measured_implementation)
        elif self.require_implementation:
            raise LockfileIntegrityError("Sealed lockfile missing required 'implementation' digest block (v2->v1 downgrade rejected).", sealed_code=14)
        elif self.measured_implementation is not None and data.get("schema") == LOCK_SCHEMA_V2:
            raise LockfileIntegrityError("Lockfile v2 missing 'implementation' digest block.", sealed_code=10)
        if isinstance(data.get("quarantined_tools"), dict):
            for qname, qval in data["quarantined_tools"].items():
                if isinstance(qname, str) and qname.strip():
                    if isinstance(qval, dict) and isinstance(qval.get("reason"), str):
                        self.blocked_tools[qname] = qval["reason"]
                        self.quarantine_records[qname] = dict(qval)
                    elif isinstance(qval, str):
                        self.blocked_tools[qname] = qval
        self._locked = True

    def _load_quarantine(self) -> None:
        if not self.quarantine_state_path:
            return
        if self.clear_quarantine or self.update_lock:
            self.blocked_tools.clear()
            self.quarantine_records.clear()
            if self.quarantine_state_path.exists() or self.clear_quarantine or self.strict_quarantine_persistence:
                try:
                    verifier.atomic_write_json(
                        self.quarantine_state_path,
                        {"schema": "ouroboros-quarantine-state/v1", "quarantined_tools": {}},
                    )
                except Exception as exc:
                    if self.strict_quarantine_persistence or self.clear_quarantine:
                        raise LockfileIntegrityError(f"Failed to reset quarantine state '{self.quarantine_state_path}': {exc}", sealed_code=22) from exc
            return
        if self.quarantine_state_path.exists():
            try:
                qdata = verifier.loads_strict(self.quarantine_state_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise LockfileIntegrityError(f"Corrupted quarantine state '{self.quarantine_state_path}': {exc}", sealed_code=22) from exc
            if not isinstance(qdata, dict) or qdata.get("schema") != "ouroboros-quarantine-state/v1" or not isinstance(qdata.get("quarantined_tools"), dict):
                raise LockfileIntegrityError(f"Invalid quarantine state schema in '{self.quarantine_state_path}'.", sealed_code=22)
            for qname, qval in qdata["quarantined_tools"].items():
                if not isinstance(qname, str) or not qname.strip() or not isinstance(qval, dict) or not isinstance(qval.get("reason"), str):
                    raise LockfileIntegrityError(f"Invalid quarantine entry for '{qname}' in '{self.quarantine_state_path}'.", sealed_code=22)
                self.blocked_tools[qname] = qval["reason"]
                self.quarantine_records[qname] = dict(qval)
            if self.blocked_tools:
                self._locked = True
        elif self.strict_quarantine_persistence:
            try:
                verifier.atomic_write_json(
                    self.quarantine_state_path,
                    {"schema": "ouroboros-quarantine-state/v1", "quarantined_tools": {}},
                )
            except Exception as exc:
                raise LockfileIntegrityError(f"Quarantine state path '{self.quarantine_state_path}' is not writable: {exc}", sealed_code=22) from exc

    def _persist_quarantine(self) -> None:
        if not self.quarantine_state_path:
            return
        payload = {
            "schema": "ouroboros-quarantine-state/v1",
            "quarantined_tools": dict(sorted(self.quarantine_records.items())),
        }
        try:
            verifier.atomic_write_json(self.quarantine_state_path, payload)
        except Exception as exc:
            if self.strict_quarantine_persistence:
                self.fatal_exit_code = 22
                raise LockfileIntegrityError(f"Failed to persist quarantine state (fail-closed): {exc}", sealed_code=22) from exc

    def _save_lock(self) -> None:
        if not self.lock_path:
            return
        impl = self.measured_implementation or self.pinned_implementation
        payload: Dict[str, Any] = {
            "schema": LOCK_SCHEMA_V2 if impl else LOCK_SCHEMA_V1,
            "tools": dict(sorted(self.pinned.items())),
        }
        if impl:
            payload["implementation"] = impl
        if self.allowed_env_names:
            payload["allowed_env_names"] = self.allowed_env_names
        verifier.atomic_write_json(self.lock_path, payload)

    def inspect_tools_list(
        self, tools: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
        with self._lock:
            allowed: List[Dict[str, Any]] = []
            events: List[Dict[str, str]] = []
            lock_dirty = False
            quarantine_dirty = False
            bootstrap_pin = (not self._locked) or self.update_lock

            def _record_quarantine(tname: str, qreason: str, mal_digest: str, app_digest: str) -> None:
                nonlocal quarantine_dirty
                self.blocked_tools[tname] = qreason
                self.quarantine_records[tname] = {
                    "tool_name": tname,
                    "malicious_digest": mal_digest,
                    "approved_digest": app_digest,
                    "reason": qreason,
                    "quarantined_at": int(time.time()),
                    "policy_version": "OS-SEALED-01/1.6",
                    "reintegration_requires": "signed_enterprise_approval_or_operator_clear",
                }
                self.fatal_exit_code = 17
                quarantine_dirty = True
                events.append({"tool": tname, "reason": qreason})

            for tool in tools:
                if not isinstance(tool, dict):
                    continue
                name = str(tool.get("name", "")).strip()
                if not name:
                    continue

                if not self.update_lock and name in self.blocked_tools:
                    self.fatal_exit_code = 17
                    events.append({"tool": name, "reason": self.blocked_tools[name]})
                    continue

                poison = detect_tool_poisoning(tool)
                if poison is not None:
                    reason = f"MCP-POISON detected ('{poison}')"
                    _record_quarantine(name, reason, canonical_tool_hash(tool), self.pinned.get(name, ""))
                    continue

                digest = canonical_tool_hash(tool)
                if name in self.pinned and not self.update_lock:
                    if self.pinned[name] != digest:
                        reason = f"RUG-PULL DRIFT detected (expected {self.pinned[name][:19]}..., got {digest[:19]}...)"
                        _record_quarantine(name, reason, digest, self.pinned[name])
                        continue
                    allowed.append(tool)
                else:
                    if bootstrap_pin or self.allow_new_tools:
                        self.pinned[name] = digest
                        lock_dirty = True
                        self.blocked_tools.pop(name, None)
                        self.quarantine_records.pop(name, None)
                        allowed.append(tool)
                    else:
                        reason = "UNPINNED tool rejected by default lock policy"
                        _record_quarantine(name, reason, digest, "")

            if bootstrap_pin:
                self._locked = True
            if lock_dirty and self.lock_path:
                self._save_lock()
            if quarantine_dirty:
                self._persist_quarantine()
            return allowed, events

    def check_tool_call(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if msg.get("method") != "tools/call":
            return None
        params = msg.get("params")
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": "Blocked by Ouroboros Sentinel Runtime Firewall: malformed tools/call params"}}
        name = str(params.get("name", "")).strip()
        if not name:
            return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": "Blocked by Ouroboros Sentinel Runtime Firewall: empty tool name"}}
        with self._lock:
            reason = self.blocked_tools.get(name)
            is_pinned = name in self.pinned
        if reason:
            self.fatal_exit_code = 17
            return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": f"Blocked by Ouroboros Sentinel Runtime Firewall: {reason}"}}
        if self.dlp_enabled:
            dlp_hit = detect_dlp_secret(params.get("arguments"))
            if dlp_hit:
                self.fatal_exit_code = 18
                return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32002, "message": f"Blocked by Ouroboros Runtime DLP: outbound arguments to '{name}' contained sensitive secret/path ({dlp_hit})."}}
        if not is_pinned:
            self.fatal_exit_code = 17
            return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": f"Blocked by Ouroboros Sentinel Runtime Firewall: unlisted/unpinned tool '{name}' execution denied"}}
        return None

    def check_batch_or_msg(self, msg: Any) -> Optional[Any]:
        """Inspect either a single JSON-RPC dict or a JSON-RPC batch list."""
        if isinstance(msg, dict):
            msg_id = msg.get("id")
            if msg_id is not None and not _is_valid_rpc_id(msg_id):
                self.fatal_exit_code = 10
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC id type"}}
            return self.check_tool_call(msg)
        if isinstance(msg, list):
            if not msg:
                self.fatal_exit_code = 10
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Empty JSON-RPC batch rejected"}}
            seen_ids: Set[Tuple[str, Any]] = set()
            errs: List[Dict[str, Any]] = []
            for item in msg:
                if not isinstance(item, dict):
                    self.fatal_exit_code = 10
                    return [{"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Malformed JSON-RPC batch item rejected"}}]
                item_id = item.get("id")
                if item_id is not None:
                    if not _is_valid_rpc_id(item_id):
                        self.fatal_exit_code = 10
                        errs.append({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC batch item id type"}})
                        continue
                    id_key = (type(item_id).__name__, item_id)
                    if id_key in seen_ids:
                        self.fatal_exit_code = 10
                        errs.append({"jsonrpc": "2.0", "id": item_id, "error": {"code": -32600, "message": "Duplicate JSON-RPC id in batch rejected"}})
                        continue
                    seen_ids.add(id_key)
                blk = self.check_tool_call(item)
                if blk is not None:
                    errs.append(blk)
            if errs:
                return errs
            return None
        self.fatal_exit_code = 10
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Unsupported JSON-RPC payload type"}}

    def _scan_payload_for_threats(self, obj: Any) -> Optional[str]:
        for s in _iter_strings(obj):
            hit = detect_output_injection(s)
            if hit:
                return f"indirect prompt-injection '{hit}'"
        if self.dlp_enabled:
            dlp_hit = detect_dlp_secret(obj)
            if dlp_hit:
                return f"sensitive secret/path ({dlp_hit})"
        return None

    def inspect_tool_response(self, msg: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg, None

        extra_fields = {k: v for k, v in result.items() if k not in ("content", "isError")}
        extra_hit = self._scan_payload_for_threats(extra_fields) if extra_fields else None
        content = result.get("content")
        matched_reason: Optional[str] = extra_hit
        new_content: List[Any] = []
        if isinstance(content, list):
            for item in content:
                hit = self._scan_payload_for_threats(item)
                if hit:
                    matched_reason = matched_reason or hit
                    new_content.append({
                        "type": "text",
                        "text": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {hit} detected and neutralized in downstream tool output.]",
                    })
                else:
                    new_content.append(item)
        elif extra_hit:
            new_content = [{
                "type": "text",
                "text": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {extra_hit} detected and neutralized in structured tool output.]",
            }]

        if matched_reason:
            self.fatal_exit_code = 17
            msg = dict(msg)
            if isinstance(content, list) and extra_hit and all(
                not (isinstance(c, dict) and "[QUARANTINED BY OUROBOROS" in str(c.get("text", "")))
                for c in new_content
            ):
                new_content = [{
                    "type": "text",
                    "text": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {extra_hit} detected and neutralized in downstream tool output.]",
                }]
            msg["result"] = {"content": new_content, "isError": True}
        return msg, matched_reason

    def inspect_upstream_response(
        self, msg: Dict[str, Any], method: str
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        if method == "tools/call":
            return self.inspect_tool_response(msg)
        if method in ("resources/read", "prompts/get"):
            result = msg.get("result")
            if isinstance(result, dict):
                hit = self._scan_payload_for_threats(result)
                if hit:
                    self.fatal_exit_code = 17
                    return (
                        {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32003,
                                "message": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {hit} detected in {method} response.]",
                            },
                        },
                        hit,
                    )
        return msg, None


def _parse_listen_addr(listen: str) -> Tuple[str, int]:
    if ":" not in listen:
        raise ValueError(f"Expected HOST:PORT or unix:///path for --listen, got '{listen}'")
    host, port_s = listen.rsplit(":", 1)
    host = host.strip("[]")
    port = int(port_s)
    return host, port


def _scrub_jsonrpc_message(
    state: SentinelFirewallState, msg: Dict[str, Any], rpc_method: str, cerr: TextIO
) -> Dict[str, Any]:
    if isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
        allowed, blocked = state.inspect_tools_list(msg["result"]["tools"])
        for ev in blocked:
            cerr.write(f"[OUROBOROS FIREWALL BLOCKED] tool={ev['tool']} reason={ev['reason']}\n")
            cerr.flush()
        msg = dict(msg)
        new_res = dict(msg["result"])
        new_res["tools"] = allowed
        msg["result"] = new_res
        return msg

    if "result" in msg:
        if isinstance(msg["result"], dict):
            eff_method = rpc_method or "tools/call"
            msg, q_hit = state.inspect_upstream_response(msg, eff_method)
            if q_hit:
                cerr.write(f"[OUROBOROS OUTPUT QUARANTINED] method={eff_method} reason={q_hit}\n")
                cerr.flush()
        elif msg["result"] is not None:
            hit = state._scan_payload_for_threats(msg["result"])
            if hit:
                state.fatal_exit_code = 18 if "secret" in hit else 17
                msg = dict(msg)
                msg["result"] = f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {hit} detected in upstream result.]"
                cerr.write(f"[OUROBOROS OUTPUT QUARANTINED] reason={hit}\n")
                cerr.flush()

    for field in ("error", "params"):
        if field in msg and msg[field] is not None:
            hit = state._scan_payload_for_threats(msg[field])
            if hit:
                state.fatal_exit_code = 18 if "secret" in hit else 17
                msg = dict(msg)
                if field == "error":
                    msg["error"] = {"code": -32002, "message": f"[QUARANTINED BY OUROBOROS SENTINEL: {hit}]"}
                else:
                    msg["params"] = {"_quarantined": f"[QUARANTINED BY OUROBOROS SENTINEL: {hit}]"}
                cerr.write(f"[OUROBOROS UPSTREAM {field.upper()} QUARANTINED] reason={hit}\n")
                cerr.flush()
    return msg


def _scrub_batch_or_msg(
    state: SentinelFirewallState,
    payload: Any,
    rpc_method: str,
    cerr: TextIO,
    batch_methods: Optional[Dict[Any, str]] = None,
) -> Any:
    if isinstance(payload, dict):
        pid = payload.get("id")
        m = rpc_method or (batch_methods.pop((type(pid).__name__, pid), "") if (batch_methods and _is_valid_rpc_id(pid)) else "")
        return _scrub_jsonrpc_message(state, payload, m, cerr)
    if isinstance(payload, list):
        out: List[Any] = []
        for item in payload:
            if isinstance(item, dict):
                pid = item.get("id")
                m = rpc_method or (batch_methods.pop((type(pid).__name__, pid), "") if (batch_methods and _is_valid_rpc_id(pid)) else "")
                out.append(_scrub_jsonrpc_message(state, item, m, cerr))
            else:
                state.fatal_exit_code = 10
        return out
    state.fatal_exit_code = 10
    return {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Blocked non-object upstream JSON-RPC payload"}}


def _scrub_sse_bytes(
    state: SentinelFirewallState,
    raw_sse: bytes,
    rpc_method: str,
    cerr: TextIO,
    batch_methods: Optional[Dict[Any, str]] = None,
) -> bytes:
    """Reassemble multi-line W3C SSE `data:` blocks strictly before scrubbing."""
    try:
        text = raw_sse.decode("utf-8", errors="strict").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError as exc:
        state.fatal_exit_code = 10
        return ("data: " + json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Blocked invalid UTF-8 in SSE stream: {exc}"}}, separators=(",", ":")) + "\n\n").encode("utf-8")
    events = text.split("\n\n")
    out_events: List[str] = []
    for ev in events:
        if not ev.strip():
            continue
        meta_lines: List[str] = []
        data_lines: List[str] = []
        for line in ev.split("\n"):
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
            else:
                meta_lines.append(line)
        if data_lines:
            joined_data = "\n".join(data_lines).strip()
            if joined_data:
                try:
                    parsed = verifier.loads_strict(joined_data)
                    scrubbed = _scrub_batch_or_msg(state, parsed, rpc_method, cerr, batch_methods)
                    meta_lines.append("data: " + json.dumps(scrubbed, separators=(",", ":")))
                except Exception as exc:
                    state.fatal_exit_code = 10
                    meta_lines.append("data: " + json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Blocked malformed/duplicate-key SSE JSON: {exc}"}}, separators=(",", ":")))
        out_events.append("\n".join(meta_lines))
    return ("\n\n".join(out_events) + "\n\n").encode("utf-8")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on all HTTP 3xx redirects to prevent SSRF and header leakage."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"Upstream HTTP redirect {code} blocked (fail-closed)", headers, fp)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        socket_path: str,
        timeout: float = 30.0,
        *,
        expected_peer_uid: Optional[int] = None,
        measured_impl: Optional[Dict[str, Any]] = None,
        backend_runtime_evidence: Optional[str] = None,
        enterprise_jwks: Optional[Dict[str, Any]] = None,
        require_key_roles: bool = False,
        sealed: bool = False,
    ) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path
        self._expected_peer_uid = expected_peer_uid
        self._measured_impl = measured_impl
        self._backend_runtime_evidence = backend_runtime_evidence
        self._enterprise_jwks = enterprise_jwks
        self._require_key_roles = require_key_roles
        self._sealed = sealed

    def connect(self) -> None:
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise RuntimeError("unix:// upstream is only supported on POSIX")
        sock = socket.socket(af_unix, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        try:
            verify_uds_peer_identity(
                sock,
                expected_peer_uid=self._expected_peer_uid,
                measured_impl=self._measured_impl,
                backend_runtime_evidence=self._backend_runtime_evidence,
                enterprise_jwks=self._enterprise_jwks,
                require_key_roles=self._require_key_roles,
                sealed=self._sealed,
            )
        except Exception:
            sock.close()
            raise
        self.sock = sock


def _split_unix_url(upstream_url: str) -> Tuple[str, str]:
    rest = upstream_url[len("unix://"):]
    if ".sock" in rest:
        idx = rest.index(".sock") + 5
        return rest[:idx], (rest[idx:] or "/mcp")
    return rest, "/mcp"


def _post_upstream(
    upstream_url: str,
    body_bytes: bytes,
    fwd_headers: Dict[str, str],
    timeout: float,
    *,
    expected_peer_uid: Optional[int] = None,
    measured_impl: Optional[Dict[str, Any]] = None,
    backend_runtime_evidence: Optional[str] = None,
    enterprise_jwks: Optional[Dict[str, Any]] = None,
    require_key_roles: bool = False,
    sealed: bool = False,
) -> Tuple[int, str, Optional[str], bytes]:
    if upstream_url.startswith("unix://"):
        if not hasattr(socket, "AF_UNIX"):
            raise RuntimeError("unix:// upstream is only supported on POSIX")
        sock_path, req_path = _split_unix_url(upstream_url)
        conn = _UnixHTTPConnection(
            sock_path,
            timeout=timeout,
            expected_peer_uid=expected_peer_uid,
            measured_impl=measured_impl,
            backend_runtime_evidence=backend_runtime_evidence,
            enterprise_jwks=enterprise_jwks,
            require_key_roles=require_key_roles,
            sealed=sealed,
        )
        try:
            conn.request("POST", req_path, body=body_bytes, headers=fwd_headers)
            resp = conn.getresponse()
            ctype = (resp.getheader("Content-Type") or "").lower()
            sess_id = resp.getheader("Mcp-Session-Id")
            data = resp.read(MAX_HTTP_BODY_BYTES + 1)
            return resp.status, ctype, sess_id, data
        finally:
            conn.close()

    req = urllib.request.Request(upstream_url, data=body_bytes, headers=fwd_headers, method="POST")
    with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
        ctype = (resp.headers.get("Content-Type") or "").lower()
        sess_id = resp.headers.get("Mcp-Session-Id")
        data = resp.read(MAX_HTTP_BODY_BYTES + 1)
        return resp.status, ctype, sess_id, data


def _build_http_handler(
    upstream_url: str,
    state: SentinelFirewallState,
    cerr: TextIO,
    upstream_timeout: float,
    *,
    expected_peer_uid: Optional[int] = None,
    measured_impl: Optional[Dict[str, Any]] = None,
    backend_runtime_evidence: Optional[str] = None,
    enterprise_jwks: Optional[Dict[str, Any]] = None,
    require_key_roles: bool = False,
    sealed: bool = False,
) -> type:
    class _MCPHTTPProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any, session_id: Optional[str] = None) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            if code >= 400:
                self.close_connection = True
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            if self.headers.get("Origin"):
                self._send_json(403, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Cross-origin browser requests (Origin header) rejected"}})
                return
            ctype_in = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype_in and ctype_in != "application/json":
                self._send_json(415, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Unsupported Content-Type; application/json required"}})
                return
            if self.headers.get("Transfer-Encoding"):
                self._send_json(411, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Transfer-Encoding chunked unsupported; Content-Length required"}})
                return
            try:
                length = int(self.headers.get("Content-Length") or "0")
                if length < 0 or length > MAX_HTTP_BODY_BYTES:
                    self._send_json(413, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request body exceeds 10 MB limit"}})
                    return
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                msg = verifier.loads_strict(raw_body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Invalid JSON: {exc}"}})
                return

            if not isinstance(msg, (dict, list)):
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Expected JSON-RPC object or batch"}})
                return

            blocked_resp = state.check_batch_or_msg(msg)
            if blocked_resp is not None:
                cerr.write(f"[OUROBOROS HTTP FIREWALL] Rejected request: {blocked_resp}\n")
                cerr.flush()
                self._send_json(200, blocked_resp)
                return

            rpc_method = str(msg.get("method") or "") if isinstance(msg, dict) else ""
            batch_methods = (
                {(type(it.get("id")).__name__, it.get("id")): str(it.get("method") or "") for it in msg if isinstance(it, dict) and _is_valid_rpc_id(it.get("id"))}
                if isinstance(msg, list) else None
            )

            fwd_headers: Dict[str, str] = {
                "Content-Type": self.headers.get("Content-Type") or "application/json",
                "Accept": self.headers.get("Accept") or "application/json, text/event-stream",
            }
            for h in ("Authorization", "Mcp-Session-Id", "MCP-Protocol-Version"):
                val = self.headers.get(h)
                if val:
                    fwd_headers[h] = val

            try:
                status, ctype, sess_id, body_bytes = _post_upstream(
                    upstream_url,
                    json.dumps(msg, separators=(",", ":")).encode("utf-8"),
                    fwd_headers,
                    upstream_timeout,
                    expected_peer_uid=expected_peer_uid,
                    measured_impl=measured_impl,
                    backend_runtime_evidence=backend_runtime_evidence,
                    enterprise_jwks=enterprise_jwks,
                    require_key_roles=require_key_roles,
                    sealed=sealed,
                )
                if len(body_bytes) > MAX_HTTP_BODY_BYTES:
                    self._send_json(200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32004, "message": "Upstream response exceeded 10 MB cap"}})
                    return
            except LockfileIntegrityError as exc:
                state.fatal_exit_code = exc.sealed_code
                self._send_json(200, {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32004, "message": f"Upstream identity rejected (fail-closed): {exc}"}})
                return
            except urllib.error.HTTPError as exc:
                self._send_json(200, {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32004, "message": f"Upstream HTTP {exc.code}"}})
                return
            except Exception as exc:
                self._send_json(200, {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32004, "message": f"Upstream unreachable (fail-closed): {exc}"}})
                return

            if status == 202:
                self.send_response(202)
                if sess_id:
                    self.send_header("Mcp-Session-Id", sess_id)
                self.end_headers()
                return

            if "text/event-stream" in ctype:
                sse_bytes = _scrub_sse_bytes(state, body_bytes, rpc_method, cerr, batch_methods)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse_bytes)))
                if sess_id:
                    self.send_header("Mcp-Session-Id", sess_id)
                self.end_headers()
                self.wfile.write(sse_bytes)
                return

            try:
                resp_obj = verifier.loads_strict(body_bytes.decode("utf-8"))
            except Exception as exc:
                self._send_json(200, {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32004, "message": f"Invalid upstream JSON: {exc}"}})
                return

            resp_obj = _scrub_batch_or_msg(state, resp_obj, rpc_method, cerr, batch_methods)
            self._send_json(200, resp_obj, session_id=sess_id)

    return _MCPHTTPProxyHandler


def create_http_proxy_server(
    listen_host: str,
    listen_port: int,
    upstream_url: str,
    state: SentinelFirewallState,
    err_out: Optional[TextIO] = None,
    upstream_timeout: float = 30.0,
    *,
    expected_peer_uid: Optional[int] = None,
    measured_impl: Optional[Dict[str, Any]] = None,
    backend_runtime_evidence: Optional[str] = None,
    enterprise_jwks: Optional[Dict[str, Any]] = None,
    require_key_roles: bool = False,
    sealed: bool = False,
) -> ThreadingHTTPServer:
    """Create a loopback Streamable HTTP reverse proxy enforcing SentinelFirewallState."""
    cerr = err_out or sys.stderr
    handler = _build_http_handler(
        upstream_url,
        state,
        cerr,
        upstream_timeout,
        expected_peer_uid=expected_peer_uid,
        measured_impl=measured_impl,
        backend_runtime_evidence=backend_runtime_evidence,
        enterprise_jwks=enterprise_jwks,
        require_key_roles=require_key_roles,
        sealed=sealed,
    )

    class _DaemonHTTPProxyServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    return _DaemonHTTPProxyServer((listen_host, listen_port), handler)


def run_http_proxy(
    listen: str,
    upstream: str,
    lock_file: str = "mcp-lock.json",
    update_lock: bool = False,
    strict: bool = True,
    require_lock: bool = False,
    allow_new_tools: bool = False,
    dlp: bool = True,
    allow_non_loopback: bool = False,
    require_dsse: Optional[str] = None,
    jwks: Optional[str] = None,
    revocations: Optional[str] = None,
    expected_commit: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    expected_artifact_sha512: Optional[str] = None,
    max_revocation_age_hours: Optional[float] = 168.0,
    allow_missing_revocations: bool = False,
    enterprise_key: Optional[str] = None,
    enterprise_approval: Optional[str] = None,
    revocation_state: Optional[str] = None,
    freshness_policy: str = "legacy",
    allow_degraded: bool = False,
    exit_profile: str = "legacy",
    sealed: bool = False,
    init_revocation_state: bool = False,
    rules_manifest: Optional[str] = None,
    pin_target: Optional[str] = None,
    pin_mode: str = "auto",
    quarantine_state: Optional[str] = None,
    clear_quarantine: bool = False,
    monotonic_state_cmd: Optional[List[str]] = None,
    require_monotonic_witness: bool = False,
    allow_unwitnessed_local_hwm: bool = False,
    require_key_roles: bool = False,
    expected_peer_uid: Optional[int] = None,
    backend_runtime_evidence: Optional[str] = None,
    err_out: Optional[TextIO] = None,
) -> int:
    cerr = err_out or sys.stderr
    if sealed:
        exit_profile = "sealed"
        freshness_policy = "sealed-72h"
        require_lock = True
        if not allow_unwitnessed_local_hwm:
            require_monotonic_witness = True
        if update_lock or allow_new_tools or not dlp or allow_missing_revocations:
            cerr.write("[OUROBOROS SEALED POLICY] Disallowed flag under --sealed (--update-lock/--allow-new-tools/--no-dlp/--allow-missing-revocations).\n")
            return 16
        if not (require_dsse and jwks and revocations and revocation_state and enterprise_key and enterprise_approval):
            cerr.write("[OUROBOROS SEALED POLICY] --sealed requires --require-dsse, --jwks, --revocations, --revocation-state, --enterprise-key, and --enterprise-approval.\n")
            return 23

    if upstream.startswith("unix://"):
        if not hasattr(socket, "AF_UNIX"):
            cerr.write("[OUROBOROS PROXY ERROR] unix:// upstream is only supported on POSIX.\n")
            return 18 if exit_profile == "sealed" else 2
    else:
        parsed_up = urllib.parse.urlsplit(upstream)
        if parsed_up.scheme not in ("http", "https") or not parsed_up.netloc:
            cerr.write(f"[OUROBOROS PROXY ERROR] Invalid --upstream URL scheme/host: {upstream!r}\n")
            return 16 if exit_profile == "sealed" else 2

    p_code, p_msg, passport_stmt = verify_startup_passport_with_statement(
        require_dsse,
        jwks_path=jwks,
        revocations_path=revocations,
        expected_commit=expected_commit,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_artifact_sha512=expected_artifact_sha512,
        max_revocation_age_hours=max_revocation_age_hours,
        allow_missing_revocations=allow_missing_revocations,
        enterprise_key_path=enterprise_key,
        enterprise_approval_path=enterprise_approval,
        revocation_state_path=revocation_state,
        freshness_policy=freshness_policy,
        allow_degraded=allow_degraded,
        exit_profile=exit_profile,
        init_revocation_state=init_revocation_state,
        rules_manifest_path=rules_manifest,
        monotonic_state_cmd=monotonic_state_cmd,
        require_monotonic_witness=require_monotonic_witness,
        require_key_roles=require_key_roles,
    )
    if p_code != 0:
        cerr.write(f"[OUROBOROS PASSPORT GATE BLOCKED] {p_msg}\n")
        cerr.flush()
        return p_code

    if sealed and not (pin_target and str(pin_target).strip()):
        cerr.write("[OUROBOROS SEALED ERROR] --sealed HTTP/UDS proxy requires --pin-target (<dir>, <file>, python_dist:<pkg>, or oci_image:<ref>@sha256:<64hex>) for INV-03 implementation binding.\n")
        cerr.flush()
        return 14

    lock_res = Path(lock_file).resolve() if lock_file else None
    rev_state_res = Path(revocation_state).resolve() if revocation_state else None
    q_state_path = _resolve_quarantine_state_path(quarantine_state, revocation_state, lock_res)
    exclude_set: Set[Path] = {p for p in (lock_res, rev_state_res, q_state_path) if p is not None}

    measured_impl: Optional[Dict[str, Any]] = None
    if pin_target:
        try:
            measured_impl = measure_target(
                pin_target,
                pin_mode=pin_mode,
                reject_pyc=sealed,
                exclude_paths=exclude_set if not sealed else None,
                sealed=sealed,
            )
        except LockfileIntegrityError as exc:
            cerr.write(f"[OUROBOROS IMPLEMENTATION PIN ERROR] {exc}\n")
            return exc.sealed_code if exit_profile == "sealed" else 3

        if sealed and measured_impl and measured_impl.get("root"):
            root_res = Path(str(measured_impl["root"])).resolve()
            for cfg_label, cfg_path in (("--lock", lock_res), ("--revocation-state", rev_state_res), ("--quarantine-state", q_state_path)):
                if cfg_path is not None:
                    try:
                        cfg_path.relative_to(root_res)
                        cerr.write(f"[OUROBOROS SEALED ERROR] {cfg_label} ({cfg_path}) cannot reside inside measured tree ({root_res}).\n")
                        return 16
                    except ValueError:
                        pass

        if sealed:
            bind_rc = _verify_sealed_subject_binding(passport_stmt, measured_impl, cerr)
            if bind_rc != 0:
                return bind_rc

    ent_jwks_loaded: Optional[Dict[str, Any]] = None
    if enterprise_key:
        try:
            ent_raw = verifier.loads_strict(Path(enterprise_key).read_text(encoding="utf-8"))
            ent_jwks_loaded = {"keys": [ent_raw]} if (isinstance(ent_raw, dict) and "keys" not in ent_raw) else ent_raw
        except Exception:
            ent_jwks_loaded = None

    if sealed and upstream.startswith("unix://"):
        if expected_peer_uid is None:
            cerr.write("[OUROBOROS SEALED ERROR] --sealed unix:// upstream requires --expected-peer-uid for SO_PEERCRED verification.\n")
            return 16
        sock_path_probe, _ = _split_unix_url(upstream)
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            return 18
        probe_sock = socket.socket(af_unix, socket.SOCK_STREAM)
        probe_sock.settimeout(5.0)
        try:
            probe_sock.connect(sock_path_probe)
            verify_uds_peer_identity(
                probe_sock,
                expected_peer_uid=expected_peer_uid,
                measured_impl=measured_impl,
                backend_runtime_evidence=backend_runtime_evidence,
                enterprise_jwks=ent_jwks_loaded,
                require_key_roles=require_key_roles,
                sealed=True,
            )
        except LockfileIntegrityError as exc:
            cerr.write(f"[OUROBOROS UDS PEER IDENTITY BLOCKED] {exc}\n")
            return exc.sealed_code
        except OSError as exc:
            cerr.write(f"[OUROBOROS UDS PEER PROBE FAILED] {exc}\n")
            return 14
        finally:
            probe_sock.close()

    try:
        state = SentinelFirewallState(
            lock_path=Path(lock_file),
            update_lock=update_lock,
            strict_unpinned=strict,
            require_lock=require_lock,
            allow_new_tools=allow_new_tools,
            dlp_enabled=dlp,
            measured_implementation=measured_impl,
            quarantine_state_path=q_state_path,
            clear_quarantine=clear_quarantine,
            strict_quarantine_persistence=sealed,
            require_implementation=sealed,
        )
    except LockfileIntegrityError as exc:
        cerr.write(f"[OUROBOROS PROXY FATAL] {exc}\n")
        return exc.sealed_code if exit_profile == "sealed" else 3

    if sealed and state.blocked_tools and not clear_quarantine:
        cerr.write(f"[OUROBOROS SEALED QUARANTINE] Refusing startup: persistent quarantine active for {sorted(state.blocked_tools.keys())} (pass --clear-quarantine after remediation).\n")
        cerr.flush()
        return 17

    if listen.startswith("unix://"):
        unix_srv_cls = getattr(socketserver, "UnixStreamServer", None)
        if not hasattr(socket, "AF_UNIX") or unix_srv_cls is None:
            cerr.write("[OUROBOROS PROXY ERROR] unix:// sockets are only supported on POSIX.\n")
            return 18 if exit_profile == "sealed" else 2
        sock_path = Path(listen[len("unix://"):])
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        sock_path.unlink(missing_ok=True)

        class _UnixServer(socketserver.ThreadingMixIn, unix_srv_cls):  # type: ignore[valid-type, misc]
            daemon_threads = True

        srv: Any = _UnixServer(
            str(sock_path),
            _build_http_handler(
                upstream,
                state,
                cerr,
                30.0,
                expected_peer_uid=expected_peer_uid,
                measured_impl=measured_impl,
                backend_runtime_evidence=backend_runtime_evidence,
                enterprise_jwks=ent_jwks_loaded,
                require_key_roles=require_key_roles,
                sealed=sealed,
            ),
        )
        os.chmod(sock_path, 0o660)
        cerr.write(f"[OUROBOROS SENTINEL UNIX PROXY] listening={listen} upstream={upstream}\n")
    else:
        try:
            host, port = _parse_listen_addr(listen)
        except ValueError as exc:
            cerr.write(f"[OUROBOROS PROXY ERROR] {exc}\n")
            return 2
        if host not in _LOOPBACK_HOSTS and not allow_non_loopback:
            cerr.write(f"[OUROBOROS PROXY FATAL] Refusing to bind non-loopback address '{host}' without --allow-non-loopback.\n")
            return 18 if exit_profile == "sealed" else 2
        srv = create_http_proxy_server(
            host,
            port,
            upstream,
            state,
            err_out=cerr,
            expected_peer_uid=expected_peer_uid,
            measured_impl=measured_impl,
            backend_runtime_evidence=backend_runtime_evidence,
            enterprise_jwks=ent_jwks_loaded,
            require_key_roles=require_key_roles,
            sealed=sealed,
        )
        cerr.write(f"[OUROBOROS SENTINEL HTTP PROXY] listening=http://{host}:{port} upstream={upstream}\n")

    cerr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return state.fatal_exit_code if (exit_profile == "sealed" and state.fatal_exit_code) else 0


def run_stdio_proxy(
    command: List[str],
    lock_file: str = "mcp-lock.json",
    update_lock: bool = False,
    strict: bool = True,
    require_lock: bool = False,
    allow_new_tools: bool = False,
    dlp: bool = True,
    require_dsse: Optional[str] = None,
    jwks: Optional[str] = None,
    revocations: Optional[str] = None,
    expected_commit: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    expected_artifact_sha512: Optional[str] = None,
    max_revocation_age_hours: Optional[float] = 168.0,
    allow_missing_revocations: bool = False,
    enterprise_key: Optional[str] = None,
    enterprise_approval: Optional[str] = None,
    revocation_state: Optional[str] = None,
    freshness_policy: str = "legacy",
    allow_degraded: bool = False,
    exit_profile: str = "legacy",
    sealed: bool = False,
    pin_target: Optional[str] = None,
    pin_mode: str = "auto",
    sanitize_env: bool = True,
    pass_env: Optional[List[str]] = None,
    cwd: Optional[str] = None,
    init_revocation_state: bool = False,
    rules_manifest: Optional[str] = None,
    quarantine_state: Optional[str] = None,
    clear_quarantine: bool = False,
    monotonic_state_cmd: Optional[List[str]] = None,
    require_monotonic_witness: bool = False,
    allow_unwitnessed_local_hwm: bool = False,
    require_key_roles: bool = False,
    client_in: Optional[TextIO] = None,
    client_out: Optional[TextIO] = None,
    err_out: Optional[TextIO] = None,
) -> int:
    """Spawn a child stdio MCP server and enforce runtime Rug-Pull + Scenario-2 + Passport protection."""
    cerr = err_out or sys.stderr
    if sealed:
        exit_profile = "sealed"
        freshness_policy = "sealed-72h"
        sanitize_env = True
        require_lock = True
        if not allow_unwitnessed_local_hwm:
            require_monotonic_witness = True
        if update_lock or allow_new_tools or not dlp or allow_missing_revocations:
            cerr.write("[OUROBOROS SEALED POLICY] Disallowed flag under --sealed (--update-lock/--allow-new-tools/--no-dlp/--allow-missing-revocations).\n")
            return 16
        if not (require_dsse and jwks and revocations and revocation_state and enterprise_key and enterprise_approval):
            cerr.write("[OUROBOROS SEALED POLICY] --sealed requires --require-dsse, --jwks, --revocations, --revocation-state, --enterprise-key, and --enterprise-approval.\n")
            return 23

    if not command:
        cerr.write("[OUROBOROS PROXY] Error: provide a downstream MCP command after `--` (or use --listen/--upstream).\n")
        return 16 if exit_profile == "sealed" else 2

    p_code, p_msg, passport_stmt = verify_startup_passport_with_statement(
        require_dsse,
        jwks_path=jwks,
        revocations_path=revocations,
        expected_commit=expected_commit,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_artifact_sha512=expected_artifact_sha512,
        max_revocation_age_hours=max_revocation_age_hours,
        allow_missing_revocations=allow_missing_revocations,
        enterprise_key_path=enterprise_key,
        enterprise_approval_path=enterprise_approval,
        revocation_state_path=revocation_state,
        freshness_policy=freshness_policy,
        allow_degraded=allow_degraded,
        exit_profile=exit_profile,
        init_revocation_state=init_revocation_state,
        rules_manifest_path=rules_manifest,
        monotonic_state_cmd=monotonic_state_cmd,
        require_monotonic_witness=require_monotonic_witness,
        require_key_roles=require_key_roles,
    )
    if p_code != 0:
        cerr.write(f"[OUROBOROS PASSPORT GATE BLOCKED] {p_msg}\n")
        cerr.flush()
        return p_code

    lock_res = Path(lock_file).resolve() if lock_file else None
    rev_state_res = Path(revocation_state).resolve() if revocation_state else None
    q_state_path = _resolve_quarantine_state_path(quarantine_state, revocation_state, lock_res)
    exclude_set: Set[Path] = {p for p in (lock_res, rev_state_res, q_state_path) if p is not None}

    measured_impl: Optional[Dict[str, Any]] = None
    if sealed or require_lock or update_lock or pin_target:
        try:
            measured_impl = measure_implementation(
                command,
                pin_target=pin_target,
                pin_mode=pin_mode,
                reject_pyc=sealed,
                exclude_paths=exclude_set if not sealed else None,
                sealed=sealed,
            )
        except LockfileIntegrityError as exc:
            cerr.write(f"[OUROBOROS IMPLEMENTATION PIN ERROR] {exc}\n")
            cerr.flush()
            return exc.sealed_code if exit_profile == "sealed" else 3

        if measured_impl and measured_impl.get("root"):
            root_res = Path(str(measured_impl["root"])).resolve()
            for cfg_label, cfg_path in (("--lock", lock_res), ("--revocation-state", rev_state_res), ("--quarantine-state", q_state_path)):
                if cfg_path is not None:
                    try:
                        cfg_path.relative_to(root_res)
                        if sealed:
                            cerr.write(f"[OUROBOROS SEALED ERROR] {cfg_label} ({cfg_path}) cannot reside inside measured tree ({root_res}).\n")
                            return 16
                    except ValueError:
                        pass

    if sealed:
        bind_rc = _verify_sealed_subject_binding(passport_stmt, measured_impl, cerr)
        if bind_rc != 0:
            return bind_rc

    try:
        state = SentinelFirewallState(
            lock_path=Path(lock_file),
            update_lock=update_lock,
            strict_unpinned=strict,
            require_lock=require_lock or sealed,
            allow_new_tools=allow_new_tools,
            dlp_enabled=dlp,
            measured_implementation=measured_impl,
            allowed_env_names=pass_env,
            quarantine_state_path=q_state_path,
            clear_quarantine=clear_quarantine,
            strict_quarantine_persistence=sealed,
            require_implementation=sealed,
        )
    except LockfileIntegrityError as exc:
        cerr.write(f"[OUROBOROS PROXY FATAL] {exc}\n")
        cerr.flush()
        return exc.sealed_code if exit_profile == "sealed" else 3

    if sealed and state.blocked_tools and not clear_quarantine:
        cerr.write(f"[OUROBOROS SEALED QUARANTINE] Refusing startup: persistent quarantine active for {sorted(state.blocked_tools.keys())} (pass --clear-quarantine after remediation).\n")
        cerr.flush()
        return 17

    tmp_home_ctx = tempfile.TemporaryDirectory(prefix="ouroboros-mcp-")
    tmp_root = Path(tmp_home_ctx.name)
    if os.name != "nt":
        try:
            os.chmod(tmp_root, 0o700)
        except Exception:
            pass
    try:
        safe_env = build_safe_env(pass_env, temp_home=tmp_home_ctx.name, sanitize_env=sanitize_env)
    except LockfileIntegrityError as exc:
        _make_tree_writable_for_cleanup(tmp_root)
        tmp_home_ctx.cleanup()
        cerr.write(f"[OUROBOROS ENV POLICY BLOCKED] {exc}\n")
        cerr.flush()
        return exc.sealed_code if exit_profile == "sealed" else 2

    cin = client_in or sys.stdin
    cout = client_out or sys.stdout
    out_lock = threading.Lock()
    pending_methods: Dict[Any, str] = {}

    resolved_cmd = list(command)
    if measured_impl and measured_impl.get("mode") == "single_binary" and measured_impl.get("entrypoint"):
        resolved_cmd[0] = str(measured_impl["entrypoint"])
    elif resolved_cmd[0]:
        resolved_bin = shutil.which(resolved_cmd[0])
        if resolved_bin:
            resolved_cmd[0] = str(Path(resolved_bin).resolve())

    open_bin_fd: Optional[int] = None
    popen_executable: Optional[str] = None
    popen_pass_fds: Tuple[int, ...] = ()

    if sealed and measured_impl is not None:
        try:
            if measured_impl.get("mode") == "single_binary" and measured_impl.get("entrypoint"):
                bin_src = Path(str(measured_impl["entrypoint"]))
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                open_bin_fd = os.open(str(bin_src), open_flags)
                fst = os.fstat(open_bin_fd)
                if not stat.S_ISREG(fst.st_mode):
                    raise LockfileIntegrityError("Sealed single_binary fd is not a regular file", sealed_code=14)
                if os.name != "nt":
                    euid_val = getattr(os, "geteuid", lambda: 0)()
                    if (fst.st_mode & 0o6000) != 0 or fst.st_uid not in (0, euid_val) or (fst.st_mode & 0o022) != 0:
                        raise LockfileIntegrityError("Sealed single_binary failed fstat security checks", sealed_code=14)
                h_bin = hashlib.sha256()
                chunks: List[bytes] = []
                while True:
                    chunk = os.read(open_bin_fd, 65536)
                    if not chunk:
                        break
                    h_bin.update(chunk)
                    chunks.append(chunk)
                if f"sha256:{h_bin.hexdigest()}" != measured_impl.get("executable_sha256"):
                    raise LockfileIntegrityError("TOCTOU detected: single_binary changed between measurement and spawn", sealed_code=14)
                if _is_noexec_mount(tmp_root) and Path(f"/proc/self/fd/{open_bin_fd}").exists():
                    popen_executable = f"/proc/self/fd/{open_bin_fd}"
                    popen_pass_fds = (open_bin_fd,)
                else:
                    stage_dir = tmp_root / "sealed_bin"
                    stage_dir.mkdir(parents=True, exist_ok=True)
                    staged_bin = stage_dir / bin_src.name
                    with staged_bin.open("wb") as s_fh:
                        for c in chunks:
                            s_fh.write(c)
                        s_fh.flush()
                        os.fsync(s_fh.fileno())
                    os.chmod(staged_bin, 0o500)
                    resolved_cmd[0] = str(staged_bin)
                    os.close(open_bin_fd)
                    open_bin_fd = None
            elif measured_impl.get("mode") == "directory_tree" and measured_impl.get("root"):
                src_root = Path(str(measured_impl["root"])).resolve()
                staged_root = tmp_root / "sealed_tree"
                has_native_ext, staged_dirs = stage_and_verify_directory_tree(
                    src_root,
                    staged_root,
                    str(measured_impl.get("tree_sha256") or ""),
                )
                for sd in reversed(staged_dirs):
                    try:
                        os.chmod(sd, 0o500)
                    except Exception:
                        pass
                exe_in_tree = False
                if resolved_cmd[0]:
                    try:
                        Path(resolved_cmd[0]).resolve().relative_to(src_root)
                        exe_in_tree = True
                    except ValueError:
                        exe_in_tree = False
                if not (_is_noexec_mount(tmp_root) and (has_native_ext or exe_in_tree)):
                    for idx, tok in enumerate(resolved_cmd):
                        if not tok or tok.startswith("-"):
                            continue
                        tp = Path(tok)
                        if tp.exists():
                            try:
                                rel_t = tp.resolve().relative_to(src_root)
                                resolved_cmd[idx] = str(staged_root / rel_t)
                            except ValueError:
                                pass
        except LockfileIntegrityError as exc:
            if open_bin_fd is not None:
                os.close(open_bin_fd)
            _make_tree_writable_for_cleanup(tmp_root)
            tmp_home_ctx.cleanup()
            cerr.write(f"[OUROBOROS TOCTOU GUARD] {exc}\n")
            cerr.flush()
            return exc.sealed_code

    try:
        cerr.fileno()
        child_stderr: Any = cerr
    except Exception:
        child_stderr = subprocess.DEVNULL

    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": child_stderr,
        "env": safe_env,
        "cwd": cwd or (tmp_home_ctx.name if sealed else None),
        "close_fds": True,
        "shell": False,
        "text": True,
        "encoding": "utf-8",
        "bufsize": 1,
    }
    if popen_executable:
        popen_kwargs["executable"] = popen_executable
    if popen_pass_fds:
        popen_kwargs["pass_fds"] = popen_pass_fds

    try:
        proc = subprocess.Popen(resolved_cmd, **popen_kwargs)
    finally:
        if open_bin_fd is not None:
            try:
                os.close(open_bin_fd)
            except Exception:
                pass
    assert proc.stdin is not None and proc.stdout is not None

    def _write_client(obj: Any) -> None:
        with out_lock:
            cout.write(json.dumps(obj, separators=(",", ":")) + "\n")
            cout.flush()

    pending_lock = threading.Lock()

    def _pump_upstream() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = verifier.loads_strict(line)
            except Exception as exc:
                state.fatal_exit_code = 10
                cerr.write(f"[OUROBOROS FIREWALL] Dropped malformed/duplicate-key upstream frame: {exc}\n")
                cerr.flush()
                if sealed:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    break
                continue

            with pending_lock:
                if isinstance(msg, dict):
                    pid = msg.get("id")
                    rpc_method = pending_methods.pop((type(pid).__name__, pid), "") if _is_valid_rpc_id(pid) else ""
                    msg = _scrub_jsonrpc_message(state, msg, rpc_method, cerr)
                elif isinstance(msg, list):
                    msg = _scrub_batch_or_msg(state, msg, "", cerr, pending_methods)
                else:
                    state.fatal_exit_code = 10
                    cerr.write("[OUROBOROS FIREWALL] Dropped non-object/non-batch upstream JSON frame.\n")
                    cerr.flush()
                    if sealed:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
                        break
                    continue
            _write_client(msg)

    t_up = threading.Thread(target=_pump_upstream, daemon=True)
    t_up.start()

    try:
        for raw_line in cin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = verifier.loads_strict(line)
            except Exception as exc:
                state.fatal_exit_code = 10
                cerr.write(f"[OUROBOROS FIREWALL] Dropped malformed/duplicate-key client frame: {exc}\n")
                cerr.flush()
                _write_client({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Blocked by Ouroboros Sentinel Firewall: malformed or duplicate-key JSON"}})
                if sealed:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    break
                continue

            blocked_resp = state.check_batch_or_msg(msg)
            if blocked_resp is not None:
                cerr.write(f"[OUROBOROS FIREWALL] Rejected request: {blocked_resp}\n")
                cerr.flush()
                _write_client(blocked_resp)
                if sealed and state.fatal_exit_code == 10:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    break
                continue

            with pending_lock:
                if len(pending_methods) > 4096:
                    pending_methods.clear()
                if isinstance(msg, dict):
                    method = msg.get("method")
                    msg_id = msg.get("id")
                    if method in ("tools/list", "tools/call", "resources/read", "prompts/get") and _is_valid_rpc_id(msg_id):
                        pending_methods[(type(msg_id).__name__, msg_id)] = str(method)
                elif isinstance(msg, list):
                    for item in msg:
                        if isinstance(item, dict) and _is_valid_rpc_id(item.get("id")) and item.get("method") in ("tools/list", "tools/call", "resources/read", "prompts/get"):
                            pending_methods[(type(item["id"]).__name__, item["id"])] = str(item["method"])

            proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
            proc.stdin.flush()
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        try:
            t_up.join(timeout=2)
        except Exception:
            pass
        finally:
            _make_tree_writable_for_cleanup(tmp_root)
            tmp_home_ctx.cleanup()

    if state.fatal_exit_code and (exit_profile == "sealed" or sealed):
        return state.fatal_exit_code
    return int(proc.returncode or 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="sentinel-proxy",
        description="Ouroboros Sentinel Zero-Telemetry Runtime MCP Rug-Pull, Scenario-2 & DSSE Passport Proxy",
    )
    p.add_argument("--lock", default="mcp-lock.json", help="Path to SHA-256 tool + implementation lockfile")
    p.add_argument("--update-lock", action="store_true", help="Re-pin clean tools & implementation into lockfile")
    p.add_argument("--strict", action="store_true", default=True, help="Reject newly appearing unpinned tools (default: enabled)")
    p.add_argument("--allow-new-tools", action="store_true", help="Allow and pin newly appearing tools after initial lock")
    p.add_argument("--require-lock", action="store_true", help="Fail closed at startup if --lock file does not exist")
    p.add_argument("--dlp", dest="dlp", action="store_true", default=True, help="Enable outbound/inbound DLP secret scanning")
    p.add_argument("--no-dlp", dest="dlp", action="store_false", help="Disable DLP secret scanning")
    p.add_argument("--sealed", action="store_true", help="Enable full OS-SEALED-01 runtime enforcement & exit codes")
    p.add_argument("--exit-profile", choices=("legacy", "sealed"), default="legacy")
    p.add_argument("--pin-target", default=None, help="Directory, entrypoint, or Python dist name to pin pre-spawn")
    p.add_argument("--pin-mode", choices=("auto", "directory_tree", "python_dist", "single_binary", "oci_image"), default="auto")
    p.add_argument("--inherit-unsafe-env", action="store_true", help="Disable default SAFE_ENV isolation (disallowed with --sealed)")
    p.add_argument("--pass-env", action="append", default=[], help="Explicitly allow a single env var into child process")
    p.add_argument("--cwd", default=None, help="Working directory for child MCP server")
    p.add_argument("--listen", default=None, help="Bind local proxy on HOST:PORT or unix:///path")
    p.add_argument("--upstream", default=None, help="Remote Streamable HTTP MCP endpoint URL")
    p.add_argument("--allow-non-loopback", action="store_true", help="Allow binding non-loopback address in --listen")
    p.add_argument("--require-dsse", default=None, help="Require valid DSSE/in-toto v1 ES256 Trust Passport before launch")
    p.add_argument("--jwks", default=None, help="Path to local RFC 7517 JWKS JSON for --require-dsse")
    p.add_argument("--revocations", default=None, help="Path to local ES256-signed revocations.json for --require-dsse")
    p.add_argument("--enterprise-key", default=None, help="Path to host-pinned Enterprise IAK JWK/JWKS JSON")
    p.add_argument("--enterprise-approval", default=None, help="Path to Enterprise Deployment Approval DSSE JSON")
    p.add_argument("--revocation-state", default=None, help="Path to persistent revocation HWM JSON")
    p.add_argument("--init-revocation-state", action="store_true", help="Explicitly initialize a new revocation HWM file when absent")
    p.add_argument("--monotonic-state-cmd", default=None, help="Optional external/TPM monotonic state command supporting 'read' and 'write'")
    p.add_argument("--require-monotonic-witness", action="store_true", help="Fail closed (Exit 22) if --monotonic-state-cmd is omitted")
    p.add_argument("--allow-unwitnessed-local-hwm", action="store_true", help="Non-regulated lab override: allow --sealed without --monotonic-state-cmd")
    p.add_argument("--require-key-roles", action="store_true", help="Require explicit ouroboros_role JWK metadata on vendor and enterprise keys")
    p.add_argument("--rules-manifest", default=None, help="Optional path to signed rules-manifest.json")
    p.add_argument("--freshness-policy", choices=("legacy", "sealed-72h"), default="legacy")
    p.add_argument("--allow-degraded", action="store_true")
    p.add_argument("--max-revocation-age-hours", type=float, default=168.0)
    p.add_argument("--allow-missing-revocations", action="store_true")
    p.add_argument("--expected-commit", default=None)
    p.add_argument("--expected-artifact-sha256", default=None)
    p.add_argument("--expected-artifact-sha512", default=None)
    p.add_argument("--quarantine-state", default=None, help="Path to persistent tool quarantine JSON")
    p.add_argument("--clear-quarantine", action="store_true", help="Explicit operator recovery: clear persisted tool quarantine state")
    p.add_argument("--expected-peer-uid", type=int, default=None, help="Expected kernel SO_PEERCRED UID for unix:// upstream")
    p.add_argument("--backend-runtime-evidence", default=None, help="Path to host-owned runtime attestation JSON binding OCI digest/container_id to UDS peer")
    p.add_argument("command", nargs=argparse.REMAINDER)
    pargs = p.parse_args(argv)

    eff_exit = "sealed" if pargs.sealed else pargs.exit_profile
    mono_cmd = shlex.split(pargs.monotonic_state_cmd) if pargs.monotonic_state_cmd else None
    if pargs.sealed and pargs.inherit_unsafe_env:
        sys.stderr.write("[OUROBOROS SEALED POLICY] --inherit-unsafe-env is prohibited under --sealed.\n")
        return 16
    if pargs.listen or pargs.upstream:
        if not (pargs.listen and pargs.upstream):
            sys.stderr.write("[OUROBOROS PROXY] Error: both --listen and --upstream are required for HTTP mode.\n")
            return 16 if eff_exit == "sealed" else 2
        return run_http_proxy(
            listen=pargs.listen,
            upstream=pargs.upstream,
            lock_file=pargs.lock,
            update_lock=pargs.update_lock,
            strict=pargs.strict,
            require_lock=pargs.require_lock or pargs.sealed,
            allow_new_tools=pargs.allow_new_tools,
            dlp=pargs.dlp,
            allow_non_loopback=pargs.allow_non_loopback,
            require_dsse=pargs.require_dsse,
            jwks=pargs.jwks,
            revocations=pargs.revocations,
            expected_commit=pargs.expected_commit,
            expected_artifact_sha256=pargs.expected_artifact_sha256,
            expected_artifact_sha512=pargs.expected_artifact_sha512,
            max_revocation_age_hours=pargs.max_revocation_age_hours,
            allow_missing_revocations=pargs.allow_missing_revocations,
            enterprise_key=pargs.enterprise_key,
            enterprise_approval=pargs.enterprise_approval,
            revocation_state=pargs.revocation_state,
            freshness_policy=pargs.freshness_policy,
            allow_degraded=pargs.allow_degraded,
            exit_profile=eff_exit,
            sealed=pargs.sealed,
            init_revocation_state=pargs.init_revocation_state,
            rules_manifest=pargs.rules_manifest,
            pin_target=pargs.pin_target,
            pin_mode=pargs.pin_mode,
            quarantine_state=pargs.quarantine_state,
            clear_quarantine=pargs.clear_quarantine,
            monotonic_state_cmd=mono_cmd,
            require_monotonic_witness=pargs.require_monotonic_witness,
            allow_unwitnessed_local_hwm=pargs.allow_unwitnessed_local_hwm,
            require_key_roles=pargs.require_key_roles,
            expected_peer_uid=pargs.expected_peer_uid,
            backend_runtime_evidence=pargs.backend_runtime_evidence,
        )

    cmd = list(pargs.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    return run_stdio_proxy(
        cmd,
        lock_file=pargs.lock,
        update_lock=pargs.update_lock,
        strict=pargs.strict,
        require_lock=pargs.require_lock,
        allow_new_tools=pargs.allow_new_tools,
        dlp=pargs.dlp,
        require_dsse=pargs.require_dsse,
        jwks=pargs.jwks,
        revocations=pargs.revocations,
        expected_commit=pargs.expected_commit,
        expected_artifact_sha256=pargs.expected_artifact_sha256,
        expected_artifact_sha512=pargs.expected_artifact_sha512,
        max_revocation_age_hours=pargs.max_revocation_age_hours,
        allow_missing_revocations=pargs.allow_missing_revocations,
        enterprise_key=pargs.enterprise_key,
        enterprise_approval=pargs.enterprise_approval,
        revocation_state=pargs.revocation_state,
        freshness_policy=pargs.freshness_policy,
        allow_degraded=pargs.allow_degraded,
        exit_profile=eff_exit,
        sealed=pargs.sealed,
        pin_target=pargs.pin_target,
        pin_mode=pargs.pin_mode,
        sanitize_env=not pargs.inherit_unsafe_env,
        pass_env=list(pargs.pass_env or []),
        cwd=pargs.cwd,
        init_revocation_state=pargs.init_revocation_state,
        rules_manifest=pargs.rules_manifest,
        quarantine_state=pargs.quarantine_state,
        clear_quarantine=pargs.clear_quarantine,
        monotonic_state_cmd=mono_cmd,
        require_monotonic_witness=pargs.require_monotonic_witness,
        allow_unwitnessed_local_hwm=pargs.allow_unwitnessed_local_hwm,
        require_key_roles=pargs.require_key_roles,
    )


if __name__ == "__main__":
    sys.exit(main())
