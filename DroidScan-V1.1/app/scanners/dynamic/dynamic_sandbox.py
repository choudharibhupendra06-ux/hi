"""
DroidScan — Module 2: Dynamic Sandbox
======================================
Runs the APK against an ALREADY-RUNNING Android emulator or device and
captures:
  - Network traffic (via mitmproxy)
  - Runtime API calls (via Frida hooks)
  - File system mutations
  - SMS / call activity

This module does NOT spawn its own emulator. The worker (running in Docker,
usually without KVM/GPU passthrough) cannot boot an AVD itself, so the
emulator/device is expected to already be running on the host (or on a
dedicated Android box) and reachable over the network.

Setup (one-time, on the host — not in the container):
    1. Start an AVD or plug in a device:
         emulator -avd DroidScan_AVD -no-snapshot -writable-system \
                   -no-audio -no-window
    2. Enable ADB over TCP so the container can reach it:
         adb tcpip 5555
    3. Push and start frida-server on the device (matching your frida
       version — check with `pip show frida`):
         adb push frida-server-<ver>-android-<arch> /data/local/tmp/frida-server
         adb shell "chmod 755 /data/local/tmp/frida-server"
         adb shell "/data/local/tmp/frida-server &"
    4. Forward frida's default port so the container can reach it:
         adb forward tcp:27042 tcp:27042

Configuration (env vars, also settable via constructor args):
    ANDROID_ADB_HOST   Host/IP of the adb server to `adb connect` to
                       (e.g. host.docker.internal, or the emulator's LAN IP).
                       Leave unset if the device is already visible to
                       `adb devices` (e.g. host networking, USB passthrough).
    ANDROID_ADB_PORT   Port for the above (default: 5555).
    ANDROID_SERIAL     Explicit adb serial to target, if multiple devices
                       are attached.
    FRIDA_HOST         host:port where frida-server is reachable
                       (default: 127.0.0.1:27042, i.e. via `adb forward`).

Usage:
    sandbox = DynamicSandbox("malware.apk")
    results = sandbox.run(timeout=120)
"""

import os
import time
import json
import subprocess
import threading
from pathlib import Path
from datetime import datetime
from typing import Optional

import frida
import adbutils
from mitmproxy import http as mhttp
from mitmproxy.options import Options
from mitmproxy.tools.dump import DumpMaster


# ─── Frida hook script ────────────────────────────────────────────────────────

FRIDA_SCRIPT = """
'use strict';

function send_event(type, data) {
    send({ type: type, payload: data });
}

Java.perform(function () {

    // ── SMS sending ──────────────────────────────────────────────────────────
    var SmsManager = Java.use('android.telephony.SmsManager');
    SmsManager.sendTextMessage.overload(
        'java.lang.String','java.lang.String','java.lang.String',
        'android.app.PendingIntent','android.app.PendingIntent'
    ).implementation = function(dest, sc, text, si, di) {
        send_event('SMS_SEND', { destination: dest, body: text });
        return this.sendTextMessage(dest, sc, text, si, di);
    };

    // ── Shell execution ───────────────────────────────────────────────────────
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('java.lang.String').implementation = function(cmd) {
        send_event('SHELL_EXEC', { command: cmd });
        return this.exec(cmd);
    };
    Runtime.exec.overload('[Ljava.lang.String;').implementation = function(cmds) {
        send_event('SHELL_EXEC', { command: cmds.join(' ') });
        return this.exec(cmds);
    };

    // ── Device ID harvesting ─────────────────────────────────────────────────
    var TelephonyManager = Java.use('android.telephony.TelephonyManager');
    TelephonyManager.getDeviceId.overload().implementation = function() {
        var id = this.getDeviceId();
        send_event('DEVICE_ID_READ', { imei: id });
        return id;
    };
    TelephonyManager.getSubscriberId.overload().implementation = function() {
        var imsi = this.getSubscriberId();
        send_event('IMSI_READ', { imsi: imsi });
        return imsi;
    };

    // ── File write ───────────────────────────────────────────────────────────
    var FileOutputStream = Java.use('java.io.FileOutputStream');
    FileOutputStream.$init.overload('java.lang.String').implementation = function(path) {
        send_event('FILE_WRITE', { path: path });
        return this.$init(path);
    };

    // ── DexClassLoader ───────────────────────────────────────────────────────
    var DexClassLoader = Java.use('dalvik.system.DexClassLoader');
    DexClassLoader.$init.implementation = function(dexPath, optDir, libPath, parent) {
        send_event('DEX_LOAD', { dex_path: dexPath });
        return this.$init(dexPath, optDir, libPath, parent);
    };

    // ── Crypto key generation ────────────────────────────────────────────────
    var KeyGenerator = Java.use('javax.crypto.KeyGenerator');
    KeyGenerator.generateKey.implementation = function() {
        var key = this.generateKey();
        send_event('CRYPTO_KEY_GEN', { algorithm: this.getAlgorithm() });
        return key;
    };

    // ── HTTP connections ─────────────────────────────────────────────────────
    var URL = Java.use('java.net.URL');
    URL.openConnection.overload().implementation = function() {
        send_event('HTTP_CONNECT', { url: this.toString() });
        return this.openConnection();
    };

    console.log('[DroidScan] Frida hooks installed successfully');
});
"""


# ─── mitmproxy addon ──────────────────────────────────────────────────────────

class TrafficCapture:
    """mitmproxy addon — collects all HTTP requests/responses."""

    def __init__(self):
        self.requests: list = []

    def request(self, flow: mhttp.HTTPFlow):
        self.requests.append({
            "method":  flow.request.method,
            "url":     flow.request.pretty_url,
            "host":    flow.request.host,
            "port":    flow.request.port,
            "headers": dict(flow.request.headers),
            "body":    flow.request.content.decode("utf-8", errors="ignore")[:500],
            "ts":      datetime.utcnow().isoformat(),
        })

    def response(self, flow: mhttp.HTTPFlow):
        if self.requests:
            self.requests[-1]["response_status"] = flow.response.status_code
            self.requests[-1]["response_size"]   = len(flow.response.content)


class SandboxConfigError(RuntimeError):
    """Raised when the sandbox can't reach a device/frida-server — not a bug,
    a setup problem, so tasks.py can surface it distinctly if useful."""


class DynamicSandbox:
    """
    Drives an already-running Android emulator/device, captures runtime
    behaviour of the target APK. Does NOT boot an emulator itself.

    Usage:
        sandbox = DynamicSandbox("malware.apk")
        results = sandbox.run(timeout=120)
    """

    PROXY_PORT = 8888

    def __init__(self, apk_path: str,
                 serial: Optional[str] = None,
                 adb_host: Optional[str] = None,
                 adb_port: Optional[int] = None,
                 frida_host: Optional[str] = None):
        self.apk_path   = Path(apk_path)
        self.serial     = serial     or os.getenv("ANDROID_SERIAL")
        self.adb_host   = adb_host   or os.getenv("ANDROID_ADB_HOST")
        self.adb_port   = adb_port   or int(os.getenv("ANDROID_ADB_PORT", "5555"))
        self.frida_host = frida_host or os.getenv("FRIDA_HOST", "127.0.0.1:27042")
        self.adb_client   = None
        self.device       = None
        self.frida_events: list  = []
        self.traffic_addon = TrafficCapture()

    def run(self, timeout: int = 120) -> dict:
        print(f"[*] Starting dynamic sandbox for: {self.apk_path.name}")
        results: dict = {
            "frida_events":    [],
            "network_traffic": [],
            "file_mutations":  [],
            "sandbox_errors":  [],
            "duration_secs":   timeout,
            "timestamp":       datetime.utcnow().isoformat() + "Z",
        }
        try:
            self._connect_device()
            self._setup_proxy()
            self._install_apk()
            self._attach_frida(timeout)
            results["frida_events"]    = self.frida_events
            results["network_traffic"] = self.traffic_addon.requests
            results["file_mutations"]  = [
                e for e in self.frida_events if e["type"] == "FILE_WRITE"
            ]
        except Exception as e:
            results["sandbox_errors"].append(str(e))
            print(f"[!] Sandbox error: {e}")
        finally:
            self._cleanup()
        print(f"[+] Dynamic analysis complete. Events: {len(self.frida_events)}, "
              f"Requests: {len(self.traffic_addon.requests)}")
        return results

    def _connect_device(self):
        """Attach to a device that is already running — never boots one."""
        if self.adb_host:
            target = f"{self.adb_host}:{self.adb_port}"
            print(f"[*] adb connect {target} ...")
            proc = subprocess.run(
                ["adb", "connect", target],
                capture_output=True, text=True, timeout=15,
            )
            if "connected" not in proc.stdout.lower() and "already" not in proc.stdout.lower():
                raise SandboxConfigError(
                    f"adb connect to {target} failed: {proc.stdout.strip() or proc.stderr.strip()}"
                )
            self.serial = target

        self.adb_client = adbutils.AdbClient()
        devices = self.adb_client.device_list()
        if not devices:
            raise SandboxConfigError(
                "No Android device/emulator reachable from the worker. Start an "
                "emulator or connect a device on the host, then either set "
                "ANDROID_ADB_HOST (for `adb connect host:port`) or make sure it's "
                "already visible to `adb devices` inside the worker container "
                "(host networking / USB passthrough)."
            )

        if self.serial:
            matches = [d for d in devices if d.serial == self.serial]
            if not matches:
                raise SandboxConfigError(
                    f"Requested device '{self.serial}' not found. "
                    f"Available: {[d.serial for d in devices]}"
                )
            self.device = matches[0]
        else:
            self.device = devices[0]
        print(f"[+] Using device: {self.device.serial}")

    def _setup_proxy(self):
        print(f"[*] Starting mitmproxy on port {self.PROXY_PORT}...")

        def run_proxy():
            opts   = Options(listen_host="127.0.0.1",
                             listen_port=self.PROXY_PORT,
                             ssl_insecure=True)
            master = DumpMaster(opts)
            master.addons.add(self.traffic_addon)
            try:
                master.run()
            except Exception:
                pass

        t = threading.Thread(target=run_proxy, daemon=True)
        t.start()
        time.sleep(2)
        # Point the device's proxy at us so traffic actually flows through
        # mitmproxy. Only meaningful for emulators (real devices need the
        # proxy IP to be reachable, which -adb_host already implies).
        proxy_target = f"{self.adb_host or '10.0.2.2'}:{self.PROXY_PORT}"
        subprocess.run(
            ["adb", "-s", self.device.serial, "shell", "settings", "put",
             "global", "http_proxy", proxy_target],
            capture_output=True,
        )

    def _install_apk(self):
        print(f"[*] Installing APK: {self.apk_path.name}")
        subprocess.run(
            ["adb", "-s", self.device.serial, "install", "-r", str(self.apk_path)],
            check=True, capture_output=True,
        )
        print("[+] APK installed")

    def _attach_frida(self, timeout: int):
        print("[*] Attaching Frida to target app...")
        package = self._get_package_name()
        subprocess.run([
            "adb", "-s", self.device.serial, "shell",
            f"monkey -p {package} -c android.intent.category.LAUNCHER 1",
        ], capture_output=True)
        time.sleep(3)
        try:
            device = frida.get_device_manager().add_remote_device(self.frida_host)
            session = device.attach(package)
            script  = session.create_script(FRIDA_SCRIPT)

            def on_message(message, data):
                if message["type"] == "send":
                    self.frida_events.append({
                        "type": message["payload"]["type"],
                        "data": message["payload"]["payload"],
                        "ts":   datetime.utcnow().isoformat(),
                    })

            script.on("message", on_message)
            script.load()
            print(f"[+] Frida running. Observing for {timeout}s...")
            time.sleep(timeout)
            session.detach()
        except frida.ProcessNotFoundError:
            raise RuntimeError(f"App process not found: {package}")
        except (frida.ServerNotRunningError, ConnectionRefusedError, frida.TransportError) as e:
            raise SandboxConfigError(
                f"Couldn't reach frida-server at {self.frida_host}: {e}. "
                "Make sure frida-server is running on the device and its port "
                "is forwarded/reachable (see module docstring for setup steps)."
            )

    def _get_package_name(self) -> str:
        from androguard.misc import AnalyzeAPK
        apk, _, _ = AnalyzeAPK(str(self.apk_path))
        return apk.get_package()

    def _cleanup(self):
        # Only tears down what THIS run created (the installed app + proxy
        # setting). The emulator/device itself is externally managed and is
        # left running for the next job.
        print("[*] Cleaning up sandbox...")
        try:
            if self.device:
                subprocess.run(
                    ["adb", "-s", self.device.serial, "shell", "settings",
                     "put", "global", "http_proxy", ":0"],
                    capture_output=True,
                )
                pkg = self._get_package_name()
                subprocess.run(
                    ["adb", "-s", self.device.serial, "uninstall", pkg],
                    capture_output=True,
                )
        except Exception:
            pass
        print("[+] Sandbox cleaned up")


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python dynamic_sandbox.py <path/to/app.apk> [timeout_secs]")
        sys.exit(1)
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 120
    sandbox = DynamicSandbox(sys.argv[1])
    results = sandbox.run(timeout=timeout)
    out_file = Path(sys.argv[1]).stem + "_dynamic_results.json"
    with open(out_file, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[+] Results saved to {out_file}")
