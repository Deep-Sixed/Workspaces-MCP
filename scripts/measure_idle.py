#!/usr/bin/env python3
"""Run the idle procedure from AGENTS.md against a release controller.

Samples a cold controller, runs worker start/call/retire cycles in the same
process, then samples again. Development tool only; the controller does not
need Python. Results are host-specific, so keep them under /evidence/.
"""

import argparse
import atexit
import datetime
import errno
import hashlib
import json
import os
import pathlib
import platform
import re as _re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

LIMITS = {"size": 10 * 2**20, "rss": 20 * 2**20, "cpu": 0.5}


class ClientError(RuntimeError):
    """Raised by Client when raise_on_error=True and a protocol or transport error occurs."""


def output(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def output_or(default, *command):
    """For facts about the build, which the measuring host may not know."""
    try:
        return output(*command)
    except (OSError, subprocess.CalledProcessError):
        return default


def host_cpu():
    ticks = [int(n) for n in pathlib.Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    return sum(ticks), ticks[3] + ticks[4]


def memory_total_bytes():
    try:
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def rss(pid):
    pages = int(pathlib.Path(f"/proc/{pid}/statm").read_text().split()[1])
    return pages * os.sysconf("SC_PAGE_SIZE")


def cpu_seconds(pid):
    fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def sample(pid, settle, seconds):
    settle_started_ns = time.time_ns()
    settle_began = time.monotonic()
    time.sleep(settle)
    settle_elapsed = time.monotonic() - settle_began
    settle_finished_ns = time.time_ns()
    total_began, idle_began = host_cpu()
    window_started_ns = time.time_ns()
    began, cpu_began = time.monotonic(), cpu_seconds(pid)
    samples = []
    sample_timestamps_ns = []
    for n in range(1, seconds + 1):
        time.sleep(max(0, began + n - time.monotonic()))
        sample_timestamps_ns.append(time.time_ns())
        samples.append(rss(pid))
    elapsed = time.monotonic() - began
    cpu_delta = cpu_seconds(pid) - cpu_began
    window_finished_ns = time.time_ns()
    total_now, idle_now = host_cpu()
    total_delta = total_now - total_began
    idle_delta = idle_now - idle_began
    peak = max(samples) if samples else rss(pid)
    percent = (100 * cpu_delta / elapsed) if elapsed > 0 else 0.0
    busy = 100 * (1 - idle_delta / max(total_delta, 1))
    return {
        "settle_started_ns": settle_started_ns,
        "settle_finished_ns": settle_finished_ns,
        "settle_elapsed_seconds": round(settle_elapsed, 4),
        "window_started_ns": window_started_ns,
        "window_finished_ns": window_finished_ns,
        "sample_timestamps_ns": sample_timestamps_ns,
        "sample_count": len(samples),
        "elapsed_seconds": round(elapsed, 4),
        "cpu_delta_seconds": round(cpu_delta, 6),
        "host_cpu_busy_percent": round(busy, 1),
        "peak_rss_bytes": peak,
        "cpu_percent_of_one_core": round(percent, 4),
        "within_budget": peak < LIMITS["rss"] and percent < LIMITS["cpu"],
    }


_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_SCRATCH_REGISTRY = {}


def _close_scratch_fds():
    for rec in _SCRATCH_REGISTRY.values():
        for key in ("dir_fd", "parent_fd"):
            fd = rec.get(key)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                rec[key] = None


atexit.register(_close_scratch_fds)


def _open_dir_nofollow_walk(path):
    abs_path = os.path.abspath(str(path))
    parts = [p for p in abs_path.split("/") if p]
    fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        for part in parts:
            next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except Exception:
        os.close(fd)
        raise


def _clear_dir_at(dir_fd):
    """Recursively remove entries inside dir_fd without following symlinks."""
    ok = True
    try:
        names = list(os.listdir(dir_fd))
    except OSError:
        return False
    for name in names:
        if name in (".", ".."):
            continue
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        except OSError:
            ok = False
            continue
        if stat.S_ISDIR(st.st_mode):
            try:
                child_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
            except OSError:
                ok = False
                continue
            try:
                cst = os.fstat(child_fd)
                if cst.st_dev != st.st_dev or cst.st_ino != st.st_ino:
                    ok = False
                    continue
                if not _clear_dir_at(child_fd):
                    ok = False
                    continue
            finally:
                os.close(child_fd)
            try:
                os.rmdir(name, dir_fd=dir_fd)
            except OSError:
                ok = False
        else:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            except OSError:
                ok = False
    return ok


def _make_scratch(base, prefix):
    my_uid = os.getuid()
    parent_fd = None
    dir_fd = None
    try:
        if base is not None:
            abs_base = os.path.abspath(str(base))
            base_parent = os.path.dirname(abs_base)
            base_leaf = os.path.basename(abs_base)
            if not base_leaf or base_leaf in (".", ".."):
                raise OSError(errno.EINVAL, f"invalid scratch base directory: {base}")
            gp_fd = _open_dir_nofollow_walk(base_parent)
            try:
                try:
                    os.mkdir(base_leaf, 0o700, dir_fd=gp_fd)
                except FileExistsError:
                    pass
                parent_fd = os.open(base_leaf, _DIR_OPEN_FLAGS, dir_fd=gp_fd)
            finally:
                os.close(gp_fd)
            pst = os.fstat(parent_fd)
            if pst.st_uid != my_uid or (pst.st_mode & 0o077) != 0:
                raise OSError(errno.EPERM, f"scratch base directory ownership/mode invalid: {abs_base}")
            actual_parent = os.readlink(f"/proc/self/fd/{parent_fd}")
            if actual_parent != abs_base:
                raise OSError(errno.ESTALE, f"scratch base directory path mismatch: {actual_parent!r} != {abs_base!r}")
        else:
            parent_fd = _open_dir_nofollow_walk(tempfile.gettempdir())
            pst = os.fstat(parent_fd)
            private_ok = pst.st_uid == my_uid and (pst.st_mode & 0o077) == 0
            sticky_ok = bool(pst.st_mode & stat.S_ISVTX)
            if not (private_ok or sticky_ok):
                raise OSError(errno.EPERM, "default temp directory lacks private ownership or sticky bit")
            actual_parent = os.readlink(f"/proc/self/fd/{parent_fd}")

        leaf = None
        for _ in range(16):
            candidate = f"{prefix}{secrets.token_hex(8)}"
            try:
                os.mkdir(candidate, 0o700, dir_fd=parent_fd)
                leaf = candidate
                break
            except FileExistsError:
                continue
        if leaf is None:
            raise OSError(errno.EEXIST, "could not allocate unique scratch directory")
        dir_fd = os.open(leaf, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        os.fchmod(dir_fd, 0o700)
        dst = os.fstat(dir_fd)
        if dst.st_uid != my_uid or (dst.st_mode & 0o077) != 0:
            raise OSError(errno.EPERM, "created scratch directory failed ownership/mode verification")
        actual_dir = os.readlink(f"/proc/self/fd/{dir_fd}")
        if actual_dir != os.path.join(actual_parent, leaf):
            raise OSError(errno.ESTALE, f"created scratch directory path mismatch: {actual_dir!r}")
        _SCRATCH_REGISTRY[actual_dir] = {
            "parent_fd": parent_fd,
            "parent_dev": pst.st_dev,
            "parent_ino": pst.st_ino,
            "parent_path": actual_parent,
            "leaf": leaf,
            "dir_fd": dir_fd,
            "dev": dst.st_dev,
            "ino": dst.st_ino,
            "canonical_path": actual_dir,
            "removed": False,
        }
        parent_fd = None
        dir_fd = None
        return pathlib.Path(actual_dir)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
        if parent_fd is not None:
            os.close(parent_fd)


def _remove_scratch(root):
    if root is None:
        return True
    key = os.path.abspath(str(root))
    rec = _SCRATCH_REGISTRY.get(key)
    if rec is None:
        return False
    if rec["removed"]:
        return True
    parent_fd = rec["parent_fd"]
    dir_fd = rec["dir_fd"]
    if parent_fd is None or dir_fd is None:
        return False
    my_uid = os.getuid()
    try:
        if os.readlink(f"/proc/self/fd/{parent_fd}") != rec["parent_path"]:
            return False
        if os.readlink(f"/proc/self/fd/{dir_fd}") != rec["canonical_path"]:
            return False
        pst = os.fstat(parent_fd)
        dst = os.fstat(dir_fd)
        if pst.st_dev != rec["parent_dev"] or pst.st_ino != rec["parent_ino"]:
            return False
        if dst.st_dev != rec["dev"] or dst.st_ino != rec["ino"] or dst.st_uid != my_uid:
            return False
        lst = os.lstat(rec["leaf"], dir_fd=parent_fd)
        if not stat.S_ISDIR(lst.st_mode) or lst.st_dev != rec["dev"] or lst.st_ino != rec["ino"]:
            return False
        if not _clear_dir_at(dir_fd):
            return False
        if os.readlink(f"/proc/self/fd/{parent_fd}") != rec["parent_path"]:
            return False
        lst2 = os.lstat(rec["leaf"], dir_fd=parent_fd)
        if not stat.S_ISDIR(lst2.st_mode) or lst2.st_dev != rec["dev"] or lst2.st_ino != rec["ino"]:
            return False
        os.close(dir_fd)
        rec["dir_fd"] = None
        dir_fd = None
        os.rmdir(rec["leaf"], dir_fd=parent_fd)
        os.close(parent_fd)
        rec["parent_fd"] = None
        rec["removed"] = True
        return True
    except OSError:
        return False


def _verify_scratch_rec(root):
    key = os.path.abspath(str(root))
    rec = _SCRATCH_REGISTRY.get(key)
    if rec is None or rec["removed"]:
        raise OSError(errno.ESTALE, f"scratch directory not active: {key}")
    parent_fd = rec["parent_fd"]
    dir_fd = rec["dir_fd"]
    if parent_fd is None or dir_fd is None:
        raise OSError(errno.ESTALE, f"scratch directory handles closed: {key}")
    my_uid = os.getuid()
    if os.readlink(f"/proc/self/fd/{parent_fd}") != rec["parent_path"]:
        raise OSError(errno.ESTALE, "scratch parent directory moved or replaced")
    if os.readlink(f"/proc/self/fd/{dir_fd}") != rec["canonical_path"]:
        raise OSError(errno.ESTALE, "scratch directory moved or replaced")
    pst = os.fstat(parent_fd)
    dst = os.fstat(dir_fd)
    if pst.st_dev != rec["parent_dev"] or pst.st_ino != rec["parent_ino"]:
        raise OSError(errno.ESTALE, "scratch parent device/inode mismatch")
    if dst.st_dev != rec["dev"] or dst.st_ino != rec["ino"] or dst.st_uid != my_uid:
        raise OSError(errno.ESTALE, "scratch directory device/inode/owner mismatch")
    lst = os.lstat(rec["leaf"], dir_fd=parent_fd)
    if not stat.S_ISDIR(lst.st_mode) or lst.st_dev != rec["dev"] or lst.st_ino != rec["ino"]:
        raise OSError(errno.ESTALE, "scratch directory leaf replaced")
    return rec


def _split_scratch_rel(rel_path):
    raw = str(rel_path)
    if not raw or raw.startswith("/") or "\x00" in raw:
        raise OSError(errno.EINVAL, f"invalid scratch relative path: {raw!r}")
    parts = raw.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise OSError(errno.EINVAL, f"invalid scratch relative path component: {raw!r}")
    return parts[:-1], parts[-1]


def _open_scratch_dir(rec, parts, create=False, mode=0o700):
    cur_fd = os.dup(rec["dir_fd"])
    cur_path = rec["canonical_path"]
    try:
        for part in parts:
            if create:
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            cur_path = os.path.join(cur_path, part)
            if os.readlink(f"/proc/self/fd/{cur_fd}") != cur_path:
                raise OSError(errno.ESTALE, f"scratch subdirectory moved: {cur_path}")
            st = os.fstat(cur_fd)
            if st.st_uid != os.getuid():
                raise OSError(errno.EPERM, f"scratch subdirectory owner mismatch: {cur_path}")
        return cur_fd, cur_path
    except Exception:
        os.close(cur_fd)
        raise


def _scratch_mkdir(root, rel_path, mode=0o700):
    rec = _verify_scratch_rec(root)
    parent_parts, leaf = _split_scratch_rel(rel_path)
    fd, _ = _open_scratch_dir(rec, [*parent_parts, leaf], create=True, mode=mode)
    os.close(fd)


def _scratch_write_text(root, rel_path, text, mode=0o600):
    rec = _verify_scratch_rec(root)
    parent_parts, leaf = _split_scratch_rel(rel_path)
    pfd, ppath = _open_scratch_dir(rec, parent_parts, create=False)
    tmp_name = f".{leaf}.tmp.{os.getpid()}.{time.time_ns()}"
    tmp_fd = None
    try:
        try:
            existing = os.lstat(leaf, dir_fd=pfd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise OSError(errno.ELOOP, f"refusing to replace non-regular scratch entry: {rel_path}")
        _verify_scratch_rec(root)
        if os.readlink(f"/proc/self/fd/{pfd}") != ppath:
            raise OSError(errno.ESTALE, f"scratch parent moved before write: {rel_path}")
        tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), mode, dir_fd=pfd)
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            tmp_fd = None
            fh.write(text)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        _verify_scratch_rec(root)
        if os.readlink(f"/proc/self/fd/{pfd}") != ppath:
            raise OSError(errno.ESTALE, f"scratch parent moved before replace: {rel_path}")
        os.replace(tmp_name, leaf, src_dir_fd=pfd, dst_dir_fd=pfd)
    except Exception:
        if tmp_fd is not None:
            os.close(tmp_fd)
        try:
            os.unlink(tmp_name, dir_fd=pfd)
        except OSError:
            pass
        raise
    finally:
        os.close(pfd)


def _scratch_touch(root, rel_path, mode=0o600):
    rec = _verify_scratch_rec(root)
    parent_parts, leaf = _split_scratch_rel(rel_path)
    pfd, ppath = _open_scratch_dir(rec, parent_parts, create=False)
    fd = None
    try:
        _verify_scratch_rec(root)
        if os.readlink(f"/proc/self/fd/{pfd}") != ppath:
            raise OSError(errno.ESTALE, f"scratch parent moved before touch: {rel_path}")
        fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), mode, dir_fd=pfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.ELOOP, f"scratch touch target is not regular: {rel_path}")
        os.fchmod(fd, mode)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(pfd)


def _scratch_unlink(root, rel_path, missing_ok=False):
    rec = _verify_scratch_rec(root)
    parent_parts, leaf = _split_scratch_rel(rel_path)
    pfd, ppath = _open_scratch_dir(rec, parent_parts, create=False)
    try:
        _verify_scratch_rec(root)
        if os.readlink(f"/proc/self/fd/{pfd}") != ppath:
            raise OSError(errno.ESTALE, f"scratch parent moved before unlink: {rel_path}")
        try:
            st = os.lstat(leaf, dir_fd=pfd)
        except FileNotFoundError:
            if missing_ok:
                return
            raise
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.ELOOP, f"refusing to unlink non-regular scratch entry: {rel_path}")
        os.unlink(leaf, dir_fd=pfd)
    finally:
        os.close(pfd)


def _scratch_read_text(root, rel_path):
    rec = _verify_scratch_rec(root)
    parent_parts, leaf = _split_scratch_rel(rel_path)
    pfd, ppath = _open_scratch_dir(rec, parent_parts, create=False)
    fd = None
    try:
        _verify_scratch_rec(root)
        if os.readlink(f"/proc/self/fd/{pfd}") != ppath:
            raise OSError(errno.ESTALE, f"scratch parent moved before read: {rel_path}")
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0), dir_fd=pfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.ELOOP, f"scratch read target is not regular: {rel_path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = None
            return fh.read()
    finally:
        if fd is not None:
            os.close(fd)
        os.close(pfd)


def _scratch_exists(root, rel_path):
    rec = _verify_scratch_rec(root)
    parent_parts, leaf = _split_scratch_rel(rel_path)
    try:
        pfd, _ = _open_scratch_dir(rec, parent_parts, create=False)
    except FileNotFoundError:
        return False
    try:
        os.lstat(leaf, dir_fd=pfd)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(pfd)


def _scratch_open_write(root, rel_path, append=False, mode=0o600):
    rec = _verify_scratch_rec(root)
    parent_parts, leaf = _split_scratch_rel(rel_path)
    pfd, ppath = _open_scratch_dir(rec, parent_parts, create=False)
    fd = None
    try:
        _verify_scratch_rec(root)
        if os.readlink(f"/proc/self/fd/{pfd}") != ppath:
            raise OSError(errno.ESTALE, f"scratch parent moved before open: {rel_path}")
        flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(leaf, flags, mode, dir_fd=pfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.ELOOP, f"scratch log target is not regular: {rel_path}")
        os.fchmod(fd, mode)
        fh = os.fdopen(fd, "a" if append else "w", encoding="utf-8")
        fd = None
        return fh
    finally:
        if fd is not None:
            os.close(fd)
        os.close(pfd)


class FakeGoogle:
    """The fake_google example, with one made-up login per workspace."""

    def __init__(self, binary, root, workspaces):
        self.scratch_root = root
        self.root = root / "google"
        _scratch_mkdir(root, "google", mode=0o700)
        for ws in workspaces:
            login = {
                "type": "authorized_user", "client_id": "test-client",
                "client_secret": "test-secret", "refresh_token": f"refresh-{ws}",
            }
            _scratch_write_text(root, f"google/{ws}.json", json.dumps(login), mode=0o600)
        self.process = subprocess.Popen([binary, str(self.root)], stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while not _scratch_exists(root, "google/port"):
            if self.process.poll() is not None or time.monotonic() > deadline:
                self.process.kill()
                sys.exit("the fake Google did not start")
            time.sleep(0.05)
        port = _scratch_read_text(root, "google/port")
        self.settings = f"[google]\ntest_server = '127.0.0.1:{port}'\ntest_ca = '{self.root}/ca.pem'\n"

    def provider(self, ws):
        return f"provider = 'google'\ncredentials = '{self.root}/{ws}.json'\n"

    def data_requests(self):
        if not _scratch_exists(self.scratch_root, "google/requests"):
            return 0
        return sum(" www.googleapis.com/" in r for r in _scratch_read_text(self.scratch_root, "google/requests").splitlines())

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass


class Echo:
    """Where native workers' connections lead: a server that sends data back."""

    def __init__(self, root, workspaces):
        self.root = root
        self.count = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self.accept, daemon=True).start()
        _scratch_write_text(root, "ca.pem", "unused by the synthetic worker", mode=0o600)
        for ws in workspaces:
            login = {
                "type": "native_extension", "generation": "idle",
                "scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
                "files": {"key": "a2V5", "token": "dG9rZW4="},
            }
            _scratch_write_text(root, f"{ws}.json", json.dumps(login), mode=0o600)
        port = self.listener.getsockname()[1]
        self.settings = f"[google]\ntest_server = '127.0.0.1:{port}'\ntest_ca = '{root}/ca.pem'\n"

    def accept(self):
        while True:
            try:
                stream = self.listener.accept()[0]
            except OSError:
                return
            self.count += 1
            threading.Thread(target=self.echo, args=(stream,), daemon=True).start()

    def echo(self, stream):
        with stream:
            try:
                while data := stream.recv(65536):
                    stream.sendall(data)
            except OSError:
                pass

    def provider(self, ws):
        return f"provider = 'native'\ncredentials = '{self.root}/{ws}.json'\n"

    def data_requests(self):
        return self.count

    def stop(self):
        try:
            self.listener.close()
        except OSError:
            pass


class Client:
    def __init__(self, runtime, ws, timeout=60, raise_on_error=False):
        self.raise_on_error = raise_on_error
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(timeout)
        self.socket.connect(str(runtime / "controller.sock"))
        self.socket.sendall((json.dumps({"workspace": ws}) + "\n").encode())
        self.reader = self.socket.makefile("r")
        self.request("initialize", {"protocolVersion": "2025-11-25"})

    def request(self, method, params, req_id=1):
        message = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        self.socket.sendall((json.dumps(message) + "\n").encode())
        raw = self.reader.readline()
        if raw == "":
            msg = f"{method} failed: EOF"
            if self.raise_on_error:
                raise EOFError(msg)
            sys.exit(msg)
        reply = json.loads(raw)
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or reply.get("id") != req_id or "result" not in reply or "error" in reply:
            msg = f"{method} failed: {reply}"
            if self.raise_on_error:
                raise ClientError(msg)
            sys.exit(msg)
        return reply["result"]

    def shutdown_socket(self):
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.socket.close()
        except OSError:
            pass

    def close(self):
        try:
            self.reader.close()
        except OSError:
            pass
        try:
            self.socket.close()
        except OSError:
            pass


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/release/workspaces-mcp")
    p.add_argument("--podman", default="podman")
    p.add_argument("--runtime", default="krun")
    p.add_argument("--image", required=True, help="synthetic worker image")
    p.add_argument("--commit", help="commit of the binary, if this is not a Git checkout")
    p.add_argument("--toolchain", help="compiler of the binary, if it was built elsewhere")
    p.add_argument("--fake-google", help="fake_google binary; provider requests then use TLS")
    p.add_argument("--native", action="store_true", help="use native mode, with relayed connections and saved logins")
    p.add_argument("--cycles", type=int, default=100)
    p.add_argument("--settle", type=int, default=30)
    p.add_argument("--seconds", type=int, default=180)
    p.add_argument("--instance", help="explicit controller instance name")
    p.add_argument("--scratch-dir", help="private parent directory for temporary workspace state")
    a = p.parse_args()

    root = _make_scratch(a.scratch_dir, "wsmcp-idle-")
    instance = a.instance or f"idle-{os.getpid()}"
    config = root / "workspaces.toml"
    text = f"instance = '{instance}'\nruntime_dir = '{root}/run'\n"
    text += f"[limits]\nidle_timeout_ms = 100\n[podman]\npath = '{a.podman}'\nruntime = '{a.runtime}'\n"
    google = None
    controller = None
    log = None
    clients = []

    def _on_signal(signum, _frame):
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    def workers():
        listing = output(
            a.podman, "ps", "--all", "--format={{.Names}}",
            f"--filter=label=io.workspaces-mcp.instance={instance}",
        )
        return len(listing.splitlines())

    def stop_resources():
        nonlocal google, log
        for c in list(clients):
            c.close()
        clients.clear()
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try:
                controller.wait(60)
            except subprocess.TimeoutExpired:
                controller.kill()
                controller.wait(10)
        if log is not None and not log.closed:
            log.close()
        if google is not None:
            google.stop()
            google = None

    try:
        if a.native:
            google = Echo(root, ("alpha", "beta"))
        elif a.fake_google:
            google = FakeGoogle(a.fake_google, root, ("alpha", "beta"))
        text += google.settings if google else ""
        for ws in ("alpha", "beta"):
            provider = google.provider(ws) if google else "provider = 'synthetic'\n"
            text += (
                f"[[workspace]]\nid = '{ws}'\nenabled = true\nadapter = 'mock'\nadapter_version = '1'\n"
                f"image = '{a.image}'\n{provider}operations = ['calendar.events.list']\n"
            )
        _scratch_write_text(root, "workspaces.toml", text, mode=0o600)

        log = _scratch_open_write(root, "log", append=False, mode=0o600)
        controller = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=log)
        deadline = time.monotonic() + 30
        while "ready" not in _scratch_read_text(root, "log"):
            if controller.poll() is not None or time.monotonic() > deadline:
                sys.exit("controller did not start:\n" + _scratch_read_text(root, "log"))
            time.sleep(0.05)

        size = os.path.getsize(a.binary)
        exe_sha256 = hashlib.sha256(pathlib.Path(a.binary).read_bytes()).hexdigest()
        workload = "native-mock-relay" if a.native else ("managed-mock-tls" if a.fake_google else "synthetic-mock")
        report = {
            "commit": a.commit or output_or("unknown", "git", "rev-parse", "HEAD"),
            "uncommitted_changes": None if a.commit else bool(output_or("", "git", "status", "--porcelain")),
            "toolchain": a.toolchain or output_or("unknown", "rustc", "--version"),
            "platform": platform.platform(),
            "kernel": platform.release(),
            "machine": platform.machine(),
            "logical_cpus": os.cpu_count() or 0,
            "memory_total_bytes": memory_total_bytes(),
            "podman": a.podman,
            "runtime": a.runtime,
            "image": a.image,
            "workload": workload,
            "instance": instance,
            "settle_seconds": a.settle,
            "sample_seconds": a.seconds,
            "executable_path": str(pathlib.Path(a.binary).resolve()),
            "executable_bytes": size,
            "executable_sha256": exe_sha256,
            "executable_within_budget": size < LIMITS["size"],
            "cold": sample(controller.pid, a.settle, a.seconds),
        }
        clients.extend(Client(root / "run", ws) for ws in ("alpha", "beta"))
        discovery_started_ns = time.time_ns()
        for client in clients:
            client.request("tools/list", {})
        discovery_finished_ns = time.time_ns()
        report["discovery_started_ns"] = discovery_started_ns
        report["discovery_finished_ns"] = discovery_finished_ns
        report["discovery_finished_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        report["workers_started_during_discovery"] = _scratch_read_text(root, "log").count(" started (")
        report["workers_after_discovery"] = workers()
        first_call = []
        calls = [("calendar_list_events", {}, {"status": 200})]
        if a.native:
            calls = [
                ("mock_scenario", {"scenario": "relay_echo", "size": 100_000}, {"echoed": 100_000}),
                ("mock_scenario", {"scenario": "renew", "token": "bmV3"}, {"saved": True}),
            ]
        cycles_completed = 0
        for _ in range(a.cycles):
            for client in clients:
                began = time.monotonic()
                for tool, arguments, answer in calls:
                    result = client.request("tools/call", {"name": tool, "arguments": arguments})
                    if result["structuredContent"] | answer != result["structuredContent"]:
                        sys.exit(f"call failed: {result}")
                first_call.append(time.monotonic() - began)
            deadline = time.monotonic() + 60
            while workers():
                if time.monotonic() > deadline:
                    sys.exit("workers did not retire")
                time.sleep(0.02)
            cycles_completed += 1
        log_text = _scratch_read_text(root, "log")
        start_ms = [int(m) for m in _re.findall(r" started \((\d+) ms\)", log_text)]
        started = len(start_ms)
        by_ws = {"alpha": 0, "beta": 0}
        ws_pat = _re.compile(rf"worker wsmcp-{_re.escape(instance)}-(alpha|beta)-[0-9a-f]+ started \(\d+ ms\)")
        for m in ws_pat.finditer(log_text):
            by_ws[m.group(1)] += 1
        for client in list(clients):
            client.close()
        clients.clear()
        report["cycles"] = a.cycles
        report["cycles_completed"] = cycles_completed
        report["workers_started"] = started
        report["workers_started_by_workspace"] = by_ws
        report["worker_start_ms_max"] = max(start_ms) if start_ms else None
        report["provider_connections"] = google.data_requests() if google else 0
        report["cold_call_ms_max"] = round(1000 * max(first_call), 1)
        report["after_cycles"] = sample(controller.pid, a.settle, a.seconds)
        report["workers_after_retirement"] = workers()

        shutdown_began = time.monotonic()
        controller.terminate()
        try:
            controller.wait(60)
        except subprocess.TimeoutExpired:
            controller.kill()
            controller.wait(10)
        report["controller_exit_code"] = controller.returncode
        report["shutdown_duration_ms"] = round((time.monotonic() - shutdown_began) * 1000, 1)

        cleanup_began = time.monotonic()
        log.close()
        if google:
            google.stop()
            google = None
        report["workers_after_shutdown"] = workers()
        scratch_cleaned = _remove_scratch(root)
        report["scratch_cleaned"] = scratch_cleaned
        report["cleanup_duration_ms"] = round((time.monotonic() - cleanup_began) * 1000, 1)

        print(json.dumps(report, indent=2))
        passed = (
            report["executable_within_budget"]
            and report["cold"]["within_budget"]
            and report["after_cycles"]["within_budget"]
            and report["workers_started_during_discovery"] == 0
            and report["workers_after_discovery"] == 0
            and report["workers_after_retirement"] == 0
            and report["workers_after_shutdown"] == 0
            and report["controller_exit_code"] == 0
            and report["cycles_completed"] == a.cycles
            and started >= 2 * a.cycles
            and by_ws["alpha"] >= a.cycles
            and by_ws["beta"] >= a.cycles
            and by_ws["alpha"] + by_ws["beta"] == started
            and scratch_cleaned
            and (not (a.native or a.fake_google) or report["provider_connections"] >= 2 * a.cycles)
        )
        sys.exit(0 if passed else "budget or lifecycle check failed")
    finally:
        stop_resources()
        _remove_scratch(root)


if __name__ == "__main__":
    main()
