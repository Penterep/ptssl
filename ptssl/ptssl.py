#!/usr/bin/python3
"""
Copyright (c) 2025 Penterep Security s.r.o.

ptssl is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

ptssl is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with ptssl.  If not, see <https://www.gnu.org/licenses/>.
"""

import argparse
import importlib
import os
import threading
import subprocess
import shutil
import itertools
import time
import json
import re
import hashlib
import socket
import ssl
import sys; sys.path.append(__file__.rsplit("/", 1)[0])
import fcntl
import uuid
import requests
from io import StringIO
from types import ModuleType
from urllib.parse import urlparse, urlunparse
from contextlib import contextmanager

from ptlibs import ptjsonlib, ptmisclib, ptnethelper
from ptlibs.ptprinthelper import ptprint, print_banner, help_print, get_colored_text
from ptlibs.threads import ptthreads, printlock
from ptlibs.http.http_client import HttpClient
from ptlibs.app_dirs import AppDirs

from helpers._thread_local_stdout import ThreadLocalStdout
from helpers.helpers import Helpers
from _version import __version__

STARTTLS_PROTOCOLS = ["ftp", "smtp", "lmtp", "pop3", "imap", "xmpp", "xmpp-server", "telnet", "ldap", "nntp", "sieve", "postgres", "mysql"]

MODULE_ORDER = ["encrypt", "tsd", "alt", "pt", "alg", "sa", "pct", "ct", "fst", "gt", "bvt", "httpr", "hsts"]

# testssl findings meaning that the target does not offer encryption (implicit TLS or STARTTLS)
NO_ENCRYPTION_FINDINGS = ["doesn't seem to be a TLS/SSL enabled server", "No STARTTLS found in handshake"]
NOT_ENCRYPTED = "not_encrypted"

# Terminal escape sequences (colors, cursor movement, charset selection) in testssl output
ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[()][0-9A-Za-z]|[@-Z\\-_])")


class PtSSL:
    def __init__(self, args):
        self.ptjsonlib   = ptjsonlib.PtJsonLib()
        self.ptthreads   = ptthreads.PtThreads()
        self._lock       = threading.Lock()
        self.args        = args
        self.http_client = HttpClient(args=self.args, ptjsonlib=self.ptjsonlib)
        self.helpers     = Helpers(args=self.args, ptjsonlib=self.ptjsonlib, http_client=self.http_client)

        self.testssl_result = self._run_testssl(args.domain)

        self.thread_local_stdout = ThreadLocalStdout(sys.stdout)
        self.thread_local_stdout.activate()

    def run(self) -> None:
        """Main method"""
        available = _get_all_available_modules()
        # HSTS and HTTP redirect tests only apply to default HTTPS (no --port/--protocol)
        if self.args.port or self.args.protocol:
            available = [m for m in available if m not in ("hsts", "httpr")]
        tests = self.args.tests or [m for m in MODULE_ORDER if m in available]

        # Without encryption only the ENCRYPT test is relevant
        if not self.helpers.encryption:
            if "encrypt" not in tests:
                ptprint("Encryption is not offered by the target, tests are not relevant", "ERROR", not self.args.json)
                self.ptjsonlib.set_status("irelevant")
                ptprint(self.ptjsonlib.get_result_json(), "", self.args.json)
                return
            tests = ["encrypt"]

        self._module_outputs = {}
        self.ptthreads.threads(list(tests), self.run_single_module, self.args.threads)

        # Print module outputs in the defined order
        for module_name in tests:
            output = self._module_outputs.get(module_name, "")
            if output:
                sys.stdout.write(output)
                sys.stdout.flush()

        self.ptjsonlib.set_status("finished")
        ptprint(self.ptjsonlib.get_result_json(), "", self.args.json)


    def _run_testssl(self, domain) -> None:
        """
        Executes testssl.sh scan against the specified domain and returns parsed JSON results.

        Determines run mode based on CLI flags:
        - --implicittls or no --protocol: implicit TLS only
        - --starttls: STARTTLS only (requires --protocol)
        - neither: try implicit first, fallback to STARTTLS if --protocol is provided

        Implicit TLS is checked before testssl is started, so testssl is not run against a service
        without encryption. The mode in which encryption is offered is stored in helpers.encryption,
        if encryption is not offered it stays None and None is returned. None is returned also when
        only the ENCRYPT test is requested and testssl does not have to be run.

        URL with plain HTTP scheme means that encryption is not offered. Only availability of the
        target is checked (ends with error if it is not available) and testssl is not run
        (--protocol, --starttls and --implicittls are ignored then).
        """
        if domain.lower().startswith("http://"):
            parsed = urlparse(domain)
            host, port = parsed.hostname, self.args.port or parsed.port or 80
            self._connect(host, port).close()
            ptprint("The provided URL uses plain HTTP, encryption is not offered", "WARNING", not self.args.json)
            self.helpers.encryption_poc.append(self.helpers.ptssl_poc(
                "Encryption", f"The provided URL uses plain HTTP, connection to {host}:{port} is not encrypted",
                f"URL: {domain}"))
            return None

        spinner_label = [None]

        def spinner_func(stop_event):
            spinner = itertools.cycle(["|", "/", "-", "\\"])
            spinner_dots = itertools.cycle(["."] * 5 + [".."] * 6 + ["..."] * 7)
            if not self.args.json:
                sys.stdout.write("\033[?25l")  # Hide cursor
                sys.stdout.flush()
            while not stop_event.is_set():
                label = f" ({spinner_label[0]})" if spinner_label[0] else ""
                ptprint(get_colored_text(
                    f"[{next(spinner)}] ", "TITLE") + f"Testssl is running{label}, please wait {next(spinner_dots)}",
                    "TEXT", not self.args.json, end="\r", flush=True, clear_to_eol=True, colortext="TITLE")
                time.sleep(0.1)
            ptprint(" ", "TEXT", not self.args.json, flush=True, clear_to_eol=True)

        testssl_bin = shutil.which("testssl") or shutil.which("testssl.sh")
        if not testssl_bin:
            self.ptjsonlib.end_error("testssl.sh is not installed or not found in PATH. Please install it first via `sudo apt install testssl.sh`.", self.args.json)
        self._testssl_bin = testssl_bin

        cache_dir = AppDirs("ptssl").get_data_dir()
        os.makedirs(cache_dir, exist_ok=True)

        hostname = domain.split("://")[-1].rstrip("/")
        target = f"{hostname}:{self.args.port}" if self.args.port else hostname

        # Quick check of implicit TLS (STARTTLS can't be checked this way, there testssl decides)
        implicit_tls = None
        if not self.args.starttls:
            parsed = urlparse(domain if "://" in domain else f"//{domain}")
            implicit_tls = self._check_implicit_tls(parsed.hostname, self.args.port or parsed.port or 443)
            if implicit_tls is False and (self.args.implicittls or not self.args.protocol):
                return None
            if implicit_tls and set(self.args.tests or []) == {"encrypt"}:
                self.helpers.encryption = "implicit TLS"
                return None

        if self.args.yes:
            ptprint("All testssl.sh warnings are disabled (--yes). The output may not be adequate.",
                    "WARNING", not self.args.json)

        if self.args.starttls:
            ptprint("You are using STARTTLS. This mechanism upgrades a plaintext connection to TLS and "
                    "is vulnerable to downgrade (MITM) attacks,\n where an attacker can prevent the transition "
                    "to encryption. Results may not reflect a fully secure configuration—consider testing "
                    "implicit TLS instead.", "VULN", not self.args.json)

        if not self.args.verbose:
            if not self.args.json:
                sys.stdout.write("\033[?25l")  # Hide cursor
            stop_spinner = threading.Event()
            spinner_thread = threading.Thread(target=spinner_func, args=(stop_spinner,))
            ptprint(f" ", "TEXT", not self.args.json, end="\n", flush=True, clear_to_eol=True)
            spinner_thread.start()

        try:
            if self.args.implicittls or not self.args.protocol:
                if self.args.implicittls:
                    spinner_label[0] = "implicit TLS"
                result = self._execute_testssl_run(target, cache_dir)
            elif self.args.starttls:
                spinner_label[0] = "STARTTLS"
                result = self._execute_testssl_run(target, cache_dir, starttls_protocol=self.args.protocol)
            else:
                spinner_label[0] = "implicit TLS"
                result = NOT_ENCRYPTED if implicit_tls is False else self._execute_testssl_run(target, cache_dir)
                if result is None or result == NOT_ENCRYPTED:
                    if not self.args.verbose:
                        stop_spinner.set()
                        spinner_thread.join()
                    ptprint("Implicit TLS failed, retrying with STARTTLS...", "WARNING", not self.args.json)
                    ptprint("You are using STARTTLS. This mechanism upgrades a plaintext connection to TLS and "
                            "is vulnerable to downgrade (MITM) attacks,\n where an attacker can prevent the transition "
                            "to encryption. Results may not reflect a fully secure configuration—consider testing "
                            "implicit TLS instead.", "VULN", not self.args.json)
                    if not self.args.verbose:
                        stop_spinner = threading.Event()
                        spinner_thread = threading.Thread(target=spinner_func, args=(stop_spinner,))
                        ptprint(f" ", "TEXT", not self.args.json, end="\n", flush=True, clear_to_eol=True)
                        spinner_thread.start()
                    spinner_label[0] = "STARTTLS"
                    result = self._execute_testssl_run(target, cache_dir, starttls_protocol=self.args.protocol)

            if not self.args.verbose:
                stop_spinner.set()
                spinner_thread.join()

            if not self.args.json:
                sys.stdout.write("\033[?25h")
                sys.stdout.flush()

            if result is None:
                self.ptjsonlib.end_error("testssl.sh did not produce any output.", self.args.json)

            if result == NOT_ENCRYPTED:
                return None

            # Spinner label holds the mode of the last testssl run
            self.helpers.encryption = spinner_label[0] or "implicit TLS"
            return result

        except subprocess.CalledProcessError as e:
            if not self.args.json:
                sys.stdout.write("\033[?25h")
                sys.stdout.flush()
            self.ptjsonlib.end_error("testssl.sh raised exception:", details=e, condition=self.args.json)

        finally:
            if not self.args.verbose:
                stop_spinner.set()
                spinner_thread.join()
            if not self.args.json:
                sys.stdout.write("\033[?25h")  # Show cursor
                sys.stdout.flush()

    def _check_implicit_tls(self, host: str, port: int):
        """
        Quickly checks whether the service offers implicit TLS by sending
        a TLS ClientHello and inspecting the first byte of the reply.
        Ends with error if it is not possible to connect to the service.

        Returns:
            True if the service replies with a TLS record (handshake or alert),
            False if it replies with plaintext (e.g. service banner or HTTP error),
            None if it can't be decided (no reply, timeout, binary reply), then testssl decides.

        When the reply is plaintext, its first line is added to the PoC of the encryption check.
        """
        outgoing = ssl.MemoryBIO()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        tls = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=host)
        try:
            tls.do_handshake()
        except ssl.SSLWantReadError:
            pass  # ClientHello is ready in outgoing buffer

        MAX_REPLY_LEN = 512

        with self._connect(host, port) as sock:
            try:
                sock.sendall(outgoing.read())
                reply = sock.recv(MAX_REPLY_LEN)
            except OSError:
                return None

            if reply[:1] in (b"\x15", b"\x16"):
                return True
            if not reply or reply[0] & 0x80:
                return None

            # Plaintext reply, read the rest of its first line for the PoC
            try:
                sock.settimeout(2)
                while b"\n" not in reply and len(reply) < MAX_REPLY_LEN:
                    chunk = sock.recv(MAX_REPLY_LEN - len(reply))
                    if not chunk:
                        break
                    reply += chunk
            except OSError:
                pass

        first_line = reply.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        first_line = "".join(ch if ch.isprintable() else "?" for ch in first_line)
        self.helpers.encryption_poc.append(self.helpers.ptssl_poc(
            "Encryption", f"TLS ClientHello sent to {host}:{port} was answered in plaintext",
            f"Reply: {first_line}"))
        return False

    def _connect(self, host: str, port: int) -> socket.socket:
        """
        Opens TCP connection to the service, so it is verified that the target exists and is available.
        Ends with error if it is not possible to connect to the service.

        Returns:
            Connected socket, the caller is responsible for closing it.
        """
        try:
            return socket.create_connection((host, port), timeout=10)
        except OSError as e:
            self.ptjsonlib.end_error(f"Cannot connect to {host}:{port}", details=str(e), condition=self.args.json)

    def _execute_testssl_run(self, target: str, cache_dir: str, starttls_protocol: str = None):
        """
        Runs testssl once against target with optional STARTTLS protocol.
        Returns parsed JSON dict on success, NOT_ENCRYPTED if the target does not offer
        encryption, or None on failure.

        The information that encryption is not offered is cached as well (with the testssl finding
        used as PoC), so other runs return it right away instead of waiting for testssl again.

        Output of testssl is always added to the JSON log (results.log), with -vv (without -j)
        it is printed to the console as well. The output is cached together with the result,
        so the log is filled also when the result is loaded from cache (cached result without
        cached output is not used and testssl is run again).
        """
        CACHE_EXPIRY_SECONDS = 30 * 60

        cache_key = f"{target}:{'starttls_' + starttls_protocol if starttls_protocol else 'implicit'}"
        hash_name = hashlib.md5(cache_key.encode("utf-8")).hexdigest()
        final_cache_file = os.path.join(cache_dir, f"{hash_name}.json")
        no_encryption_file = os.path.join(cache_dir, f"{hash_name}.noenc")
        output_file = os.path.join(cache_dir, f"{hash_name}.log")
        temp_cache_file = os.path.join(cache_dir, f"{hash_name}_{uuid.uuid4().hex}.tmp")

        with self.acquire_testssl_lock(cache_key, cache_dir):
            cached_output = None
            try:
                with open(output_file, "r", errors="replace") as f:
                    cached_output = f.read()
            except OSError:
                pass

            if cached_output is not None and os.path.exists(final_cache_file):
                try:
                    if (time.time() - os.path.getmtime(final_cache_file)) <= CACHE_EXPIRY_SECONDS:
                        with open(final_cache_file, "r") as f:
                            data = json.load(f)
                        self._use_cached_output(cached_output, starttls_protocol)
                        return data
                except Exception:
                    try:
                        os.remove(final_cache_file)
                    except Exception:
                        pass

            if cached_output is not None and os.path.exists(no_encryption_file) and (time.time() - os.path.getmtime(no_encryption_file)) <= CACHE_EXPIRY_SECONDS:
                # Cached testssl finding is needed for the PoC, without it (older cache) testssl is run again
                try:
                    with open(no_encryption_file, "r") as f:
                        no_encryption_entry = json.load(f)
                except Exception:
                    no_encryption_entry = None
                if no_encryption_entry:
                    self._use_cached_output(cached_output, starttls_protocol)
                    self.helpers.encryption_poc.append(self.helpers.testssl_poc(no_encryption_entry))
                    return NOT_ENCRYPTED

            if os.path.exists(temp_cache_file):
                try:
                    os.remove(temp_cache_file)
                except Exception:
                    pass

            warnings_mode = "off" if self.args.yes else "batch"
            cmd = [self._testssl_bin, "--warnings", warnings_mode, "--jsonfile", temp_cache_file]
            if starttls_protocol:
                cmd += ["--starttls", starttls_protocol]
            cmd.append(target)

            output = self._run_testssl_process(cmd)
            self._add_testssl_output_to_log(output, starttls_protocol)

            try:
                if not os.path.exists(temp_cache_file) or os.path.getsize(temp_cache_file) == 0:
                    return None
                with open(temp_cache_file, "r") as f:
                    data = json.load(f)
                no_encryption_entry = next((entry for entry in data
                                            if any(text in entry.get("finding", "") for text in NO_ENCRYPTION_FINDINGS)), None)
                if no_encryption_entry:
                    # Output is written before the result, so cached result always has its output
                    with open(output_file, "w") as f:
                        f.write(output)
                    with open(no_encryption_file, "w") as f:
                        json.dump(no_encryption_entry, f)
                    self.helpers.encryption_poc.append(self.helpers.testssl_poc(no_encryption_entry))
                    return NOT_ENCRYPTED
                if any(entry.get("id") == "scanTime" and "Scan interrupted" in entry.get("finding", "") for entry in data):
                    return None
                with open(output_file, "w") as f:
                    f.write(output)
                os.replace(temp_cache_file, final_cache_file)
                return data
            except Exception:
                return None
            finally:
                # Temp file is left only after failed run
                if os.path.exists(temp_cache_file):
                    try:
                        os.remove(temp_cache_file)
                    except Exception:
                        pass

    def _run_testssl_process(self, cmd: list) -> str:
        """
        Runs testssl and returns its whole output (stdout and stderr).
        With -vv (without -j) the output is printed to the console while testssl is running.
        """
        print_output = self.args.verbose and not self.args.json
        lines = []
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              bufsize=1, universal_newlines=True, errors="replace") as process:
            try:
                for line in process.stdout:
                    lines.append(line)
                    if print_output:
                        sys.stdout.write(line)
                        sys.stdout.flush()
                process.wait()
            except BaseException:
                process.kill()
                raise
        return "".join(lines)

    def _use_cached_output(self, output: str, starttls_protocol: str = None) -> None:
        """Uses cached testssl output as if testssl was run: prints it with -vv (without -j) and adds it to the JSON log."""
        if self.args.verbose and not self.args.json:
            sys.stdout.write(output)
            sys.stdout.flush()
        self._add_testssl_output_to_log(output, starttls_protocol)

    def _add_testssl_output_to_log(self, output: str, starttls_protocol: str = None) -> None:
        """
        Adds testssl output to the JSON log (results.log) under a header with the mode of the run.
        Colors and other escape sequences are removed, lines are separated by \\r\\n.
        """
        header = f"testssl.sh ({'STARTTLS' if starttls_protocol else 'implicit TLS'})"
        text = ANSI_ESCAPE.sub("", output).strip("\r\n")
        self.ptjsonlib.add_to_log("\r\n".join([header, *(line.rstrip() for line in text.splitlines())]))

    @contextmanager
    def acquire_testssl_lock(self, domain: str, cache_dir: str):
        """
        Context manager for exclusive testssl execution per domain.

        If another process is already testing the same URL, this will block
        until the lock is released. Lock is automatically released when the
        context exits or if the process is terminated normally.

        Args:
            domain (str): domain to test
            cache_dir (str): directory for cache and lock files
        """
        os.makedirs(cache_dir, exist_ok=True)
        hash_name = hashlib.md5(domain.encode("utf-8")).hexdigest()
        lock_file_path = os.path.join(cache_dir, f"{hash_name}.lock")

        with open(lock_file_path, "w") as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            try:
                yield
            finally:
                pass

    def run_single_module(self, module_name: str) -> None:
        """
        Safely loads and executes a specified module's `run()` function.

        The method locates the module file in the "modules" directory, imports it dynamically,
        and executes its `run()` method with provided arguments and a shared `ptjsonlib` object.
        It also redirects stdout/stderr to a thread-local buffer for isolated output capture.

        If the module or its `run()` method is missing, or if an error occurs during execution,
        it logs appropriate messages to the user.

        Args:
            module_name (str): The name of the module (without `.py` extension) to execute.
        """
        try:
            with self._lock:
                module = _import_module_from_path(module_name)

            if hasattr(module, "run") and callable(module.run):
                buffer = StringIO()
                self.thread_local_stdout.set_thread_buffer(buffer)
                try:
                    module.run(
                        args=self.args,
                        ptjsonlib=self.ptjsonlib,
                        helpers=self.helpers,
                        testssl_result=self.testssl_result
                    )

                except Exception as e:
                    ptprint(e, "ERROR", not self.args.json)
                finally:
                    self.thread_local_stdout.clear_thread_buffer()
                    with self._lock:
                        self._module_outputs[module_name] = buffer.getvalue()
            else:
                ptprint(f"Module '{module_name}' does not have 'run' function", "WARNING", not self.args.json)

        except FileNotFoundError as e:
            ptprint(f"Module '{module_name}' not found", "ERROR", not self.args.json)
        except Exception as e:
            ptprint(f"Error running module '{module_name}': {e}", "ERROR", not self.args.json)



def _import_module_from_path(module_name: str) -> ModuleType:
    """
    Dynamically imports a Python module from a given file path.

    This method uses `importlib` to load a module from a specific file location.
    The module is then registered in `sys.modules` under the provided name.

    Args:
        module_name (str): Name under which to register the module.

    Returns:
        ModuleType: The loaded Python module object.

    Raises:
        ImportError: If the module cannot be found or loaded.
    """
    module_path = os.path.join(os.path.dirname(__file__), "modules", f"{module_name}.py")

    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None:
        raise ImportError(f"Cannot find spec for {module_name} at {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module

def _get_all_available_modules() -> list:
    """
    Returns a list of available Python module names from the 'modules' directory.

    Modules must:
    - Not start with an underscore
    - Have a '.py' extension
    """
    modules_folder = os.path.join(os.path.dirname(__file__), "modules")
    available_modules = [
        f.rsplit(".py", 1)[0]
        for f in sorted(os.listdir(modules_folder))
        if f.endswith(".py") and not f.startswith("_")
    ]
    return available_modules

def get_help():
    """
    Generate structured help content for the CLI tool.

    This function dynamically builds a list of help sections including general
    description, usage, examples, and available options. The list of tests (modules)
    is generated at runtime by scanning the 'modules' directory and reading each module's
    optional '__TESTLABEL__' attribute to describe it.

    Returns:
        list: A list of dictionaries, where each dictionary represents a section of help
              content (e.g., description, usage, options). The 'options' section includes
              available command-line flags and dynamically discovered test modules.
    """

    # Build dynamic help from available modules
    def _get_available_modules_help() -> list:
        rows = []
        available_modules = _get_all_available_modules()
        modules_folder = os.path.join(os.path.dirname(__file__), "modules")
        for module in available_modules:
            mod = _import_module_from_path(module)
            label = getattr(mod, "__TESTLABEL__", f"Test for {module.upper()}")
            row = ["", "", f" {module.upper()}", label.rstrip(':')]
            rows.append(row)
        return sorted(rows, key=lambda x: x[2])

    return [
        {"description": ["Wrapper for testssl.sh"]},
        {"usage": ["ptssl <options>"]},
        {"usage_example": [
            "ptssl -d https://www.example.com",
            "ptssl -d example.com --port 465",
            "ptssl -d example.com --port 465 --protocol smtp",
            "ptssl -d example.com --port 465 --implicittls",
            "ptssl -d example.com --port 587 --protocol smtp --starttls",
        ]},
        {"options": [
            ["-d",  "--domain",                    "<domain>",            "Connect to domain"],
            ["-u",  "--url",                       "<url>",               "Alias for --domain"],
            ["-po", "--port",                      "<port>",              "Target port (if omitted, default port is used)"],
            ["-pr", "--protocol",                  "<protocol>",          "Application protocol (requires --port); enables STARTTLS fallback"],
            ["",    "",                            "",                    "Supported protocols: ftp, smtp, lmtp, pop3, imap, xmpp, xmpp-server,telnet, ldap, nntp, sieve, postgres, mysql"],
            ["-st", "--starttls",                  "",                    "Force STARTTLS (requires --protocol with a STARTTLS-capable protocol)"],
            ["-it",  "--implicittls",              "",                    "Force implicit TLS only (no STARTTLS fallback)"],
            ["-ts", "--tests",                     "<test>",              "Specify one or more tests to perform:"],
            *_get_available_modules_help(),
            ["-t",  "--threads",                   "<threads>",           "Set thread count (default 10)"],
            ["-vv", "--verbose",                   "",                    "Show verbose output"],
            ["-y",  "--yes",                       "",                    "Skip all testssl.sh warnings (runs with --warnings off); output may not be adequate"],
            ["-v",  "--version",                   "",                    "Show script version and exit"],
            ["-h",  "--help",                      "",                    "Show this help message and exit"],
            ["-j",  "--json",                      "",                    "Output in JSON format"],
        ]
        }]

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(add_help="False", description=f"{SCRIPTNAME} <options>")
    parser.add_argument("-d",  "--domain", "-u", "--url", type=str, required=True)
    parser.add_argument("-po", "--port",       type=int, default=None)
    parser.add_argument("-pr", "--protocol",   type=str, default=None)
    parser.add_argument("-st", "--starttls",   action="store_true")
    parser.add_argument("-it",  "--implicittls", action="store_true")
    parser.add_argument("-ts", "--tests",      type=lambda s: s.lower(), nargs="+")
    parser.add_argument("-t",  "--threads",    type=int, default=10)
    parser.add_argument("-vv", "--verbose",    action="store_true")
    parser.add_argument("-y",  "--yes",        action="store_true")
    parser.add_argument("-j",  "--json",       action="store_true")
    parser.add_argument("-v",  "--version",    action='version', version=f'{SCRIPTNAME} {__version__}')
    parser.add_argument("--socket-address",    type=str, default=None)
    parser.add_argument("--socket-port",       type=str, default=None)
    parser.add_argument("--process-ident",     type=str, default=None)

    if len(sys.argv) == 1 or "-h" in sys.argv or "--help" in sys.argv:
        ptprint(help_print(get_help(), SCRIPTNAME, __version__))
        sys.exit(0)

    args = parser.parse_args()

    if args.protocol and not args.port:
        ptjsonlib.PtJsonLib().end_error("--protocol requires --port to be specified.", condition=args.json)

    if args.starttls and args.implicittls:
        ptjsonlib.PtJsonLib().end_error("--starttls and --implicittls cannot be used together.", condition=args.json)

    if args.starttls and not args.protocol:
        ptjsonlib.PtJsonLib().end_error("--starttls requires --protocol to be specified.", condition=args.json)

    if args.starttls and args.protocol not in STARTTLS_PROTOCOLS:
        ptjsonlib.PtJsonLib().end_error(
            f"--starttls: protocol '{args.protocol}' is not supported by testssl. "
            f"Supported protocols: {', '.join(STARTTLS_PROTOCOLS)}", condition=args.json)

    print_banner(SCRIPTNAME, __version__, args.json, 0)
    return args

def main():
    global SCRIPTNAME
    SCRIPTNAME = os.path.splitext(os.path.basename(__file__))[0]
    args = parse_args()
    script = PtSSL(args)
    script.run()

if __name__ == "__main__":
    main()
