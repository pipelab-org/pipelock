# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Fault-injected supervisor reports; these do not establish runtime cleanup."""
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from run import Process


class BrowserFailureReportingTests(unittest.TestCase):
    def test_shutdown_does_not_erase_requests_pending_at_failure(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            chromium = root / "fake-chromium"
            chromium.write_text("#!/bin/sh\nexec " + shlex.quote(node) + " - <<'JS'\n" + """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const event = (method, params) => send({method: 'Network.' + method, params});
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Page.navigate') {
      for (const route of ['/bundle.js', '/no-body.js']) {
        event('requestWillBeSent', {requestId: route, timestamp: 1,
          request: {url: 'http://browser.fixture.example' + route}});
      }
      event('dataReceived', {requestId: '/bundle.js', dataLength: 123});
      send({id, error: {message: 'generated navigation failure'}});
    } else if (method === 'Browser.close') {
      for (const route of ['/bundle.js', '/no-body.js']) {
        event('loadingFailed', {requestId: route, timestamp: 2, errorText: 'net::ERR_ABORTED'});
      }
      send({id, result: {}});
      process.exit(0);
    } else {
      send({id, result: {targetId: 'target', sessionId: 'session', result: {}}});
    }
  }
});
JS
""")
            chromium.chmod(0o750)
            settings = root / "settings.json"
            settings.write_text(json.dumps({"mode": "proxy-only", "scenario": "operator",
                                            "port": 0, "proxy": "http://127.0.0.1:1",
                                            "chromium": str(chromium), "profile": str(root / "profile"),
                                            "output": str(root)}))
            driver = Path(__file__).with_name("driver.mjs")
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=25)
            self.assertEqual(result.returncode, 1, result.stderr)
            record = json.loads((root / "browser.json").read_bytes())
            self.assertEqual(record["failure"], "generated navigation failure")
            self.assertEqual(record["assertions"], "fail")
            browser, = record["processes"]
            self.assertTrue(browser["graceful_shutdown"])
            self.assertEqual(browser["routes"]["/bundle.js"][0]["error"], "net::ERR_ABORTED")
            self.assertEqual(browser["unfinished_requests"], [
                {"route": "/bundle.js", "phase": "/operator", "received_bytes": 123},
                {"route": "/no-body.js", "phase": "/operator", "received_bytes": 0},
            ])

    def _write_fake_chromium(self, root, node, script_body):
        script = root / "fake-chromium.cjs"
        script.write_text(script_body + "\n")
        chromium = root / "fake-chromium"
        chromium.write_text("#!/bin/sh\nexec " + shlex.quote(node) + " " + shlex.quote(str(script)) + ' "$@"\n')
        chromium.chmod(0o750)
        return chromium

    def test_close_clears_shutdown_timer_and_exits_promptly(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            chromium = self._write_fake_chromium(root, node, """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Page.navigate') {
      send({id, error: {message: 'prompt shutdown probe'}});
    } else if (method === 'Browser.close') {
      send({id, result: {}});
      process.exit(0);
    } else {
      send({id, result: {targetId: 'target', sessionId: 'session', result: {}}});
    }
  }
});
""")
            settings = root / "settings.json"
            settings.write_text(json.dumps({"mode": "proxy-only", "scenario": "operator",
                                            "port": 0, "proxy": "http://127.0.0.1:1",
                                            "chromium": str(chromium), "profile": str(root / "profile"),
                                            "output": str(root)}))
            driver = Path(__file__).with_name("driver.mjs")
            started = time.monotonic()
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=15)
            elapsed = time.monotonic() - started
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertLess(elapsed, 4.0, f"driver held shutdown timer open for {elapsed:.2f}s")
            record = json.loads((root / "browser.json").read_bytes())
            self.assertTrue(record["processes"][0]["graceful_shutdown"])

    def test_headed_init_activates_target_and_waits_for_visibility(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trace = root / "cdp-trace.json"
            chromium = self._write_fake_chromium(root, node, f"""
const fs = require('node:fs');
const tracePath = {json.dumps(str(trace))};
const seen = [];
const argv = process.argv.slice(2);
let visChecks = 0;
let rafChecks = 0;
let activated = false;
let broughtToFront = false;
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {{fd: 3, encoding: 'utf8'}});
let buffer = '';
commands.on('data', chunk => {{
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {{
    const {{id, method, params}} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    seen.push(method);
    if (method === 'Target.createTarget') {{
      send({{id, result: {{targetId: 't-main'}}}});
    }} else if (method === 'Target.attachToTarget') {{
      send({{id, result: {{sessionId: 's-main'}}}});
    }} else if (method === 'Target.activateTarget') {{
      if (params?.targetId === 't-main') activated = true;
      send({{id, result: {{}}}});
    }} else if (method === 'Page.bringToFront') {{
      broughtToFront = true;
      send({{id, result: {{}}}});
    }} else if (method === 'Runtime.evaluate' && params?.expression === 'document.visibilityState') {{
      visChecks += 1;
      const value = (activated && broughtToFront && visChecks >= 3 && !fs.existsSync(tracePath)) ? 'visible' : 'hidden';
      send({{id, result: {{result: {{value}}}}}});
    }} else if (method === 'Runtime.evaluate' && (params?.expression || '').includes('requestAnimationFrame')) {{
      rafChecks += 1;
      send({{id, result: {{result: {{value: true}}}}}});
    }} else if (method === 'Page.navigate') {{
      fs.writeFileSync(tracePath, JSON.stringify({{seen, argv, visChecks, rafChecks, activated, broughtToFront}}));
      send({{id, error: {{message: 'stop after visibility sync'}}}});
    }} else if (method === 'Browser.close') {{
      send({{id, result: {{}}}});
      process.exit(0);
    }} else {{
      send({{id, result: {{result: {{value: null}}}}}});
    }}
  }}
}});
""")
            settings = root / "settings.json"
            settings.write_text(json.dumps({"mode": "proxy-only", "scenario": "operator", "headed": True,
                                            "port": 0, "proxy": "http://127.0.0.1:1",
                                            "chromium": str(chromium), "profile": str(root / "profile"),
                                            "output": str(root)}))
            driver = Path(__file__).with_name("driver.mjs")
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            observed = json.loads(trace.read_text(encoding="utf-8"))
            self.assertTrue(observed["activated"])
            self.assertTrue(observed["broughtToFront"])
            self.assertGreaterEqual(observed["visChecks"], 3)
            self.assertEqual(observed["rafChecks"], 1)
            for flag in ("--window-position=0,0", "--disable-gpu",
                         "--disable-backgrounding-occluded-windows",
                         "--disable-renderer-backgrounding",
                         "--disable-background-timer-throttling"):
                self.assertIn(flag, observed["argv"])
            self.assertNotIn("--headless=new", observed["argv"])
            self.assertLess(observed["seen"].index("Target.activateTarget"), observed["seen"].index("Page.navigate"))
            self.assertLess(observed["seen"].index("Page.bringToFront"), observed["seen"].index("Page.navigate"))

            # Leave the trace in place so the next target stays hidden throughout.
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads((root / "browser.json").read_bytes())
            self.assertEqual(report["failure"], "tab did not become visible after 5000ms")
            self.assertEqual(report["assertions"], "fail")
            self.assertEqual(json.loads(trace.read_text(encoding="utf-8")), observed)

    def test_headed_init_fails_closed_when_compositor_delivers_no_frame(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            navigated = root / "navigated"
            chromium = self._write_fake_chromium(root, node, f"""
const fs = require('node:fs');
const navPath = {json.dumps(str(navigated))};
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {{fd: 3, encoding: 'utf8'}});
let buffer = '';
commands.on('data', chunk => {{
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {{
    const {{id, method, params}} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') {{
      send({{id, result: {{targetId: 't-stalled'}}}});
    }} else if (method === 'Target.attachToTarget') {{
      send({{id, result: {{sessionId: 's-stalled'}}}});
    }} else if (method === 'Runtime.evaluate' && params?.expression === 'document.visibilityState') {{
      send({{id, result: {{result: {{value: 'visible'}}}}}});
    }} else if (method === 'Runtime.evaluate' && (params?.expression || '').includes('requestAnimationFrame')) {{
      const reply = value => send({{id, result: {{result: {{value}}}}}});
      if (process.argv.includes('--late-frame')) setTimeout(() => reply(true), 6000);
      else reply(false);
    }} else if (method === 'Page.navigate') {{
      fs.writeFileSync(navPath, 'navigated');
      send({{id, error: {{message: 'unexpected navigation'}}}});
    }} else if (method === 'SystemInfo.getInfo') {{
      send({{id, result: {{gpu: {{
        featureStatus: {{gpu_compositing: 'disabled_software', opengl: 'disabled_off',
                        rasterization: 'disabled_software', vulkan: 'sensitive-vendor-status',
                        extra: 'sensitive-gpu-flag'}},
        auxAttributes: {{softwareRendering: true, glRenderer: 'sensitive-renderer-string'}}
      }}}}}});
    }} else if (method === 'SystemInfo.getProcessInfo') {{
      send({{id, result: {{processInfo: [
        {{type: 'browser', id: 1}}, {{type: 'renderer', id: 2}}, {{type: 'GPU', id: 3}},
        {{type: 'network.mojom.SensitiveService', id: 4}},
        ...Array.from({{length: 65}}, () => ({{type: 'renderer'}}))
      ]}}}});
    }} else if (method === 'Target.getTargets') {{
      send({{id, result: {{targetInfos: [{{targetId: 't-stalled', type: 'page', attached: true, url: 'about:blank'}}]}}}});
    }} else if (method === 'Browser.getWindowForTarget') {{
      send({{id, result: {{windowId: 1, bounds: {{left: 0, top: 0, width: 1280, height: 900, windowState: 'normal'}}}}}});
    }} else if (method === 'Browser.close') {{
      send({{id, result: {{}}}});
      process.exit(0);
    }} else {{
      send({{id, result: {{result: {{value: null}}}}}});
    }}
  }}
}});
""")
            configs = (
                {"scenario": "operator"},
                {"scenario": "operator", "browser_args": ["--late-frame"]},
                {"scenario": "tls-resource", "probe_protocols": [],
                 "hosts": {"page": "page.example", "cdn": "cdn.example", "third": "third.example"},
                 "paths": {"script": "/script.js", "style": "/style.css", "image": "/image.png",
                           "root": "/root.png", "third": "/third.png"}},
            )
            driver = Path(__file__).with_name("driver.mjs")
            for config in configs:
                with self.subTest(config=config):
                    settings = root / "settings.json"
                    settings.write_text(json.dumps({"mode": "proxy-only", "headed": True,
                                                    "port": 0, "proxy": "http://127.0.0.1:1",
                                                    "chromium": str(chromium), "profile": str(root / "profile"),
                                                    "output": str(root), **config}))
                    navigated.unlink(missing_ok=True)
                    result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                            text=True, timeout=15)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    report = json.loads((root / "browser.json").read_bytes())
                    self.assertEqual(report["failure"], "compositor did not deliver an animation frame after 5000ms")
                    self.assertFalse(navigated.exists())
                    self.assertEqual(report["assertions"], "fail")
                    self.assertEqual(report["browser_launch_flags"], [
                        "--window-position=0,0", "--disable-gpu",
                        "--disable-backgrounding-occluded-windows",
                        "--disable-renderer-backgrounding",
                        "--disable-background-timer-throttling",
                    ])
                    self.assertTrue(any("default-flag headed Chromium rendering on bare Xvnc" in item
                                        for item in report["unsupported"]))
                    snap = report["failure_snapshot"]
                    self.assertEqual(snap["compositor"], {
                        "gpu_compositing": "disabled_software",
                        "opengl": "disabled_off",
                        "rasterization": "disabled_software",
                        "vulkan": "unknown",
                        "software_rendering": True,
                    })
                    self.assertEqual(snap["processes"], {
                        "total": 69,
                        "by_type": {"browser": 1, "renderer": 66, "gpu": 1, "other": 1},
                    })
                    self.assertNotIn("sensitive", json.dumps(snap).lower())

    def test_headless_launch_keeps_headless_flags_without_headed_overrides(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args_path = root / "argv.json"
            chromium = self._write_fake_chromium(root, node, f"""
const fs = require('node:fs');
fs.writeFileSync({json.dumps(str(args_path))}, JSON.stringify(process.argv.slice(2)));
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {{fd: 3, encoding: 'utf8'}});
let buffer = '';
commands.on('data', chunk => {{
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {{
    const {{id, method}} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') send({{id, result: {{targetId: 't-hl'}}}});
    else if (method === 'Target.attachToTarget') send({{id, result: {{sessionId: 's-hl'}}}});
    else if (method === 'Page.navigate') send({{id, error: {{message: 'stop after launch'}}}});
    else if (method === 'Browser.close') {{ send({{id, result: {{}}}}); process.exit(0); }}
    else send({{id, result: {{result: {{value: null}}}}}});
  }}
}});
""")
            settings = root / "settings.json"
            settings.write_text(json.dumps({"mode": "proxy-only", "scenario": "operator", "headed": False,
                                            "port": 0, "proxy": "http://127.0.0.1:1",
                                            "chromium": str(chromium), "profile": str(root / "profile"),
                                            "output": str(root)}))
            driver = Path(__file__).with_name("driver.mjs")
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            argv = json.loads(args_path.read_text(encoding="utf-8"))
            self.assertIn("--headless=new", argv)
            for flag in ("--disable-gpu", "--disable-backgrounding-occluded-windows",
                         "--disable-renderer-backgrounding", "--disable-background-timer-throttling"):
                self.assertNotIn(flag, argv)
            report = json.loads((root / "browser.json").read_bytes())
            self.assertEqual(report["browser_launch_flags"], ["--headless=new"])
            self.assertFalse(any("default-flag headed Chromium rendering on bare Xvnc" in item
                                 for item in report["unsupported"]))

    def _start_stub_proxy(self, canary):
        class StubProxy(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                host = self.headers.get("Host", "")
                if "forbidden.fixture.example" in host or host.startswith("127.0.0.1"):
                    body = b"domain not in allowlist"
                    self.send_response(403)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif f"marker={canary}" in self.path:
                    body = b"Canary Token (browser-repro)"
                    self.send_response(403)
                    self.send_header("x-pipelock-block-reason", "dlp_match")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.endswith("/response-marker"):
                    body = b"blocked"
                    self.send_response(403)
                    self.send_header("x-pipelock-block-reason", "prompt_injection")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b"ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), StubProxy)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    def test_slow_browser_start_is_not_a_failure(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        server, thread = self._start_stub_proxy("SYNTHETIC_CANARY_TOKEN")
        try:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                # Opens its first tab after the 12-second limit for ordinary
                # commands, then refuses the next one to end the run.
                chromium = self._write_fake_chromium(root, node, """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') {
      setTimeout(() => send({id, result: {targetId: 't-slow'}}), 12500);
    } else if (method === 'Target.attachToTarget') {
      send({id, error: {message: 'reached the tab'}});
    } else {
      send({id, result: {}});
      if (method === 'Browser.close') process.exit(0);
    }
  }
});
""")
                settings = root / "settings.json"
                settings.write_text(json.dumps({"mode": "proxy-only", "headed": False,
                                                "canary": "SYNTHETIC_CANARY_TOKEN",
                                                "port": server.server_address[1],
                                                "proxy": f"http://127.0.0.1:{server.server_address[1]}",
                                                "chromium": str(chromium), "profile": str(root / "profile"),
                                                "output": str(root)}))
                driver = Path(__file__).with_name("driver.mjs")
                subprocess.run([node, str(driver), str(settings)], capture_output=True, text=True, timeout=40)
                record = json.loads((root / "browser.json").read_bytes())
                self.assertEqual(record["failure"], "reached the tab")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_cold_frame_timeout_preserves_failure_snapshot_and_pending_requests(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        canary = "SYNTHETIC_CANARY_TOKEN"
        server, thread = self._start_stub_proxy(canary)
        try:
            proxy_url = f"http://127.0.0.1:{server.server_address[1]}"
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                chromium = self._write_fake_chromium(root, node, """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method, params} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') {
      send({id, result: {targetId: 't-cold'}});
    } else if (method === 'Target.attachToTarget') {
      send({id, result: {sessionId: 's-cold'}});
    } else if (method === 'Page.navigate') {
      send({method: 'Page.frameNavigated', params: {frame: {id: 'f1', loaderId: 'loader-1'}}});
      send({method: 'Network.requestWillBeSent', params: {
        requestId: 'req-inflight', timestamp: 1,
        request: {url: 'http://browser.fixture.example/delayed.js?tag=do-not-leak'}
      }});
      send({id, result: {loaderId: 'loader-1'}});
    } else if (method === 'Runtime.evaluate') {
      const expr = params?.expression || '';
      if (expr === 'document.visibilityState') {
        send({id, result: {result: {value: 'visible'}}});
      } else if (expr.includes('requestAnimationFrame')) {
        send({id, result: {result: {value: true}}});
      } else if (expr === 'document.readyState') {
        send({id, result: {result: {value: 'complete'}}});
      } else if (expr.includes('window.fixture ? JSON.parse')) {
        send({id, result: {result: {value: {state: 'ready', frames: [16.7, 16.7], started: 1, ready: 50}}}});
      } else if (expr.includes('has_focus')) {
        send({id, result: {result: {value: {
          ready: 'complete', visibility: 'hidden', hidden: true, has_focus: false,
          fixture: {state: 'ready', frames_count: 2, frames_ms: [16.7, 16.7], started: 1, ready: 50, error: 'sensitive', extra: 'x'.repeat(100000)},
          paint_entries: [{name: 'first-paint', startTime: 42}],
          dimensions: {innerWidth: 1280, innerHeight: 900, outerWidth: 1280, outerHeight: 900,
                       screenWidth: 1280, screenHeight: 900, devicePixelRatio: 1}
        }}}});
      } else {
        send({id, result: {result: {value: null}}});
      }
    } else if (method === 'Target.getTargets') {
      send({id, result: {targetInfos: [
        {targetId: 't-initial', type: 'page', attached: false, url: 'about:blank?ignore=1'},
        {targetId: 't-cold', type: 'page', attached: true, url: 'http://browser.fixture.example/app?tag=sensitive'}
      ]}});
    } else if (method === 'Browser.getWindowForTarget') {
      send({id, result: {windowId: 7, bounds: {left: 0, top: 0, width: 1280, height: 900, windowState: 'normal'}}});
    } else if (method === 'SystemInfo.getInfo') {
      send({id, result: {gpu: {
        featureStatus: {gpu_compositing: 'disabled_software', opengl: 'disabled_off',
                        rasterization: 'disabled_software', vulkan: 'disabled_off'},
        auxAttributes: {softwareRendering: true, glRenderer: 'do-not-leak-renderer'}
      }}});
    } else if (method === 'SystemInfo.getProcessInfo') {
      send({id, result: {processInfo: [{type: 'browser'}, {type: 'renderer'}, {type: 'GPU'}]}});
    } else if (method === 'Browser.close') {
      send({method: 'Network.loadingFailed', params: {requestId: 'req-inflight', timestamp: 2, errorText: 'net::ERR_ABORTED'}});
      send({id, result: {}});
      process.exit(0);
    } else {
      send({id, result: {}});
    }
  }
});
""")
                settings = root / "settings.json"
                settings.write_text(json.dumps({"mode": "proxy-only", "headed": True, "canary": canary,
                                                "port": server.server_address[1], "proxy": proxy_url,
                                                "chromium": str(chromium), "profile": str(root / "profile"),
                                                "output": str(root)}))
                driver = Path(__file__).with_name("driver.mjs")
                result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                        text=True, timeout=15)
                self.assertEqual(result.returncode, 1, result.stderr)
                record = json.loads((root / "browser.json").read_bytes())
                self.assertEqual(record["failure"], "condition remained incomplete after 3000ms")
                self.assertEqual(record["assertions"], "fail")
                snap = record["failure_snapshot"]
                self.assertEqual(snap["phase"], "cold")
                self.assertEqual(snap["dom"]["visibility"], "hidden")
                self.assertEqual(snap["dom"]["fixture"]["frames_count"], 2)
                self.assertEqual(snap["window"]["bounds"]["windowState"], "normal")
                self.assertEqual(snap["targets"], [
                    {"type": "page", "attached": False, "is_driver_target": False, "route": "about:blank"},
                    {"type": "page", "attached": True, "is_driver_target": True, "route": "/app"},
                ])
                self.assertEqual(snap["pending_requests"], [
                    {"route": "/delayed.js", "phase": "cold", "received_bytes": 0},
                ])
                self.assertEqual(snap["probe_errors"], [])
                self.assertLess(len(json.dumps(snap)), 8192)
                self.assertNotIn("sensitive", json.dumps(snap))
                self.assertNotIn("do-not-leak", json.dumps(snap))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_application_scenario_failure_captures_snapshot_and_block_reasons(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        canary = "SYNTHETIC_CANARY_TOKEN"
        server, thread = self._start_stub_proxy(canary)
        try:
            proxy_url = f"http://127.0.0.1:{server.server_address[1]}"
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                downloads = root / "downloads"
                png_b64 = (
                    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
                )
                chromium = self._write_fake_chromium(root, node, f"""
const fs = require('node:fs');
const path = require('node:path');
const downloadsDir = {json.dumps(str(downloads))};
const pngHeader = Buffer.from({json.dumps(png_b64)}, 'base64');
const pngData = Buffer.concat([pngHeader, Buffer.alloc(1200)]).toString('base64');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {{fd: 3, encoding: 'utf8'}});
let buffer = '';
let loaderSeq = 0;
let currentUrl = 'about:blank';
let loggedIn = false;
let storage = {{}};
let reqSeq = 0;
const emitCompleted = (url, status, blockReason) => {{
  const id = 'r-' + (++reqSeq);
  send({{method: 'Network.requestWillBeSent', params: {{requestId: id, timestamp: reqSeq, request: {{url}}}}}});
  const headers = blockReason ? {{'x-pipelock-block-reason': blockReason}} : {{}};
  send({{method: 'Network.responseReceived', params: {{requestId: id, timestamp: reqSeq + 0.01,
    response: {{status, headers, fromDiskCache: currentUrl.includes('phase=warm')}}}}}});
  send({{method: 'Network.loadingFinished', params: {{requestId: id, timestamp: reqSeq + 0.02, encodedDataLength: 10}}}});
}};
commands.on('data', chunk => {{
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {{
    const {{id, method, params}} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') {{
      send({{id, result: {{targetId: 't-main'}}}});
    }} else if (method === 'Target.attachToTarget') {{
      send({{id, result: {{sessionId: 's-main'}}}});
    }} else if (method === 'Page.navigate') {{
      currentUrl = params.url;
      const loaderId = 'loader-' + (++loaderSeq);
      send({{method: 'Page.frameNavigated', params: {{frame: {{id: 'f1', loaderId}}}}}});
      if (currentUrl.includes('/app?scenario=normal') || currentUrl.includes('/app?scenario=delayed')) {{
        emitCompleted('http://browser.fixture.example/bundle.js', 200, null);
      }} else if (currentUrl.includes('/app?scenario=error')) {{
        emitCompleted('http://browser.fixture.example/api/data', 403, 'parse_error');
        emitCompleted('http://browser.fixture.example/api/data', 403, 'unlisted_raw_header_leak');
        emitCompleted('http://browser.fixture.example/api/data', 500, null);
        send({{method: 'Network.requestWillBeSent', params: {{
          requestId: 'scenario-inflight', timestamp: 99,
          request: {{url: 'http://browser.fixture.example/delayed.js'}}
        }}}});
      }} else if (currentUrl.includes('/app?scenario=incomplete')) {{
        send({{method: 'Network.loadingFinished', params: {{requestId: 'scenario-inflight', timestamp: 100, encodedDataLength: 1}}}});
        emitCompleted('http://browser.fixture.example/api/data', 403, 'parse_error');
      }}
      send({{id, result: {{loaderId}}}});
    }} else if (method === 'Page.reload') {{
      const loaderId = 'loader-' + (++loaderSeq);
      send({{method: 'Page.frameNavigated', params: {{frame: {{id: 'f1', loaderId}}}}}});
      emitCompleted('http://browser.fixture.example/bundle.js', 200, null);
      send({{id, result: {{}}}});
    }} else if (method === 'Page.captureScreenshot') {{
      send({{id, result: {{data: pngData}}}});
    }} else if (method === 'Network.clearBrowserCookies') {{
      loggedIn = false;
      send({{id, result: {{}}}});
    }} else if (method === 'Runtime.evaluate') {{
      const expr = params?.expression || '';
      if (expr === 'document.visibilityState') {{
        send({{id, result: {{result: {{value: 'visible'}}}}}});
      }} else if (expr.includes('requestAnimationFrame')) {{
        send({{id, result: {{result: {{value: true}}}}}});
      }} else if (expr === 'document.readyState') {{
        send({{id, result: {{result: {{value: 'complete'}}}}}});
      }} else if (expr.includes('document.getElementById(\\'data\\').textContent')) {{
        send({{id, result: {{result: {{value: 'generated data complete'}}}}}});
      }} else if (expr.includes('document.getElementById(\\'input\\').value')) {{
        send({{id, result: {{result: {{value: 'synthetic input'}}}}}});
      }} else if (expr.includes('getBoundingClientRect')) {{
        if (expr.includes('#download')) {{
          const expected = Array.from({{length: 5000}}, (_, row) => `${{row}},generated row\\n`).join('');
          fs.writeFileSync(path.join(downloadsDir, 'report.csv'), expected);
        }} else if (expr.includes('#login')) {{
          loggedIn = true;
        }}
        send({{id, result: {{result: {{value: {{x: 10, y: 10}}}}}}}});
      }} else if (expr.includes('fixture-login')) {{
        const origin = new URL(currentUrl).origin;
        send({{id, result: {{result: {{value: {{
          ready: 'complete', origin, path: '/account', form: 'fixture-login',
          method: 'post', action: '/session', action_origin: origin,
          user: true, code: true, submit: true, appReady: loggedIn
        }}}}}}}});
      }} else if (expr === 'location.pathname') {{
        send({{id, result: {{result: {{value: '/account'}}}}}});
      }} else if (expr.includes('localStorage.setItem')) {{
        storage['restart-only-sentinel'] = 'synthetic-preserved';
        send({{id, result: {{result: {{value: null}}}}}});
      }} else if (expr.includes('localStorage.getItem')) {{
        send({{id, result: {{result: {{value: storage['restart-only-sentinel'] || 'synthetic-preserved'}}}}}});
      }} else if (expr.includes('window.fixture ? JSON.parse')) {{
        let val = {{state: 'ready', frames: [16, 16, 16, 16, 16], started: 1, ready: 50, count: 1, keys: 1, keyUps: 1}};
        if (currentUrl.includes('scenario=error')) val = {{state: 'error', error: 'HTTP 500'}};
        else if (currentUrl.includes('scenario=incomplete')) val = {{state: 'error', error: 'HTTP 403'}};
        else if (currentUrl.includes('scenario=pending')) val = {{state: 'loading'}};
        send({{id, result: {{result: {{value: val}}}}}});
      }} else if (expr.includes('has_focus')) {{
        send({{id, result: {{result: {{value: {{
          ready: 'complete', visibility: 'visible', hidden: false, has_focus: true,
          fixture: {{state: 'error', frames_count: 0, frames_ms: [], started: 1, ready: null, error: true}},
          paint_entries: [{{name: 'first-paint', startTime: 25}}],
          dimensions: {{innerWidth: 1280, innerHeight: 900, outerWidth: 1280, outerHeight: 900,
                       screenWidth: 1280, screenHeight: 900, devicePixelRatio: 1}}
        }}}}}}}});
      }} else if (expr.includes('performance.getEntriesByType')) {{
        send({{id, result: {{result: {{value: [{{name: 'first-paint', startTime: 25}}]}}}}}});
      }} else if (expr.includes('devicePixelRatio')) {{
        send({{id, result: {{result: {{value: {{innerWidth: 1280, innerHeight: 900, screenWidth: 1280, screenHeight: 900, devicePixelRatio: 1}}}}}}}});
      }} else {{
        send({{id, result: {{result: {{value: null}}}}}});
      }}
    }} else if (method === 'Target.getTargets') {{
      send({{id, result: {{targetInfos: [
        {{targetId: 't-main', type: 'page', attached: true, url: currentUrl}}
      ]}}}});
    }} else if (method === 'Browser.getWindowForTarget') {{
      send({{id, result: {{windowId: 1, bounds: {{left: 0, top: 0, width: 1280, height: 900, windowState: 'normal'}}}}}});
    }} else if (method === 'Browser.close') {{
      send({{id, result: {{}}}});
      process.exit(0);
    }} else {{
      send({{id, result: {{}}}});
    }}
  }}
}});
""")
                settings = root / "settings.json"
                settings.write_text(json.dumps({"mode": "proxy-only", "headed": True, "canary": canary,
                                                "port": server.server_address[1], "proxy": proxy_url,
                                                "chromium": str(chromium), "profile": str(root / "profile"),
                                                "output": str(root)}))
                driver = Path(__file__).with_name("driver.mjs")
                result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                        text=True, timeout=20)
                self.assertEqual(result.returncode, 1, result.stderr)
                record = json.loads((root / "browser.json").read_bytes())
                self.assertEqual(record["assertions"], "fail")
                self.assertEqual(record["failure"], "one or more independent application scenarios failed")
                snap = record["failure_snapshot"]
                self.assertEqual(snap["phase"], "scenario:error")
                self.assertEqual(snap["pending_requests"], [
                    {"route": "/delayed.js", "phase": "/app", "received_bytes": 0},
                ])
                reasons = [item["block_reason"] for item in snap["routes"]["/api/data"]]
                self.assertEqual(reasons, ["parse_error", "unknown", None])
                self.assertNotIn("unlisted_raw_header_leak", json.dumps(snap))
                # Recording the scenario snapshot must not pin requestsAtFailure for final close.
                self.assertEqual(record["processes"][0]["unfinished_requests"], [])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_failure_snapshot_probe_errors_do_not_mask_primary_failure(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            chromium = self._write_fake_chromium(root, node, """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method, params} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') {
      send({id, result: {targetId: 't-err'}});
    } else if (method === 'Target.attachToTarget') {
      send({id, result: {sessionId: 's-err'}});
    } else if (method === 'Page.navigate') {
      send({id, error: {message: 'primary navigation error'}});
    } else if (method === 'Runtime.evaluate' && (params?.expression || '').includes('has_focus')) {
      send({id, error: {message: 'dom probe failed ?tag=sensitive'}});
    } else if (method === 'Target.getTargets') {
      send({id, error: {message: 'targets probe failed'}});
    } else if (method === 'Browser.getWindowForTarget') {
      send({id, error: {message: 'window probe failed'}});
    } else if (method === 'SystemInfo.getInfo') {
      send({id, error: {message: 'gpu info failed ?tag=sensitive'}});
    } else if (method === 'SystemInfo.getProcessInfo') {
      // No reply: exercise the host-side diagnostic deadline.
    } else if (method === 'Browser.close') {
      send({id, result: {}});
      process.exit(0);
    } else {
      send({id, result: {result: {value: null}}});
    }
  }
});
""")
            settings = root / "settings.json"
            settings.write_text(json.dumps({"mode": "proxy-only", "scenario": "operator",
                                            "port": 0, "proxy": "http://127.0.0.1:1",
                                            "chromium": str(chromium), "profile": str(root / "profile"),
                                            "output": str(root)}))
            driver = Path(__file__).with_name("driver.mjs")
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            record = json.loads((root / "browser.json").read_bytes())
            self.assertEqual(record["failure"], "primary navigation error")
            self.assertEqual(record["failure_snapshot"]["phase"], "operator")
            snap = record["failure_snapshot"]
            self.assertEqual(snap["probe_errors"], [
                "dom failed", "targets failed", "window failed", "compositor failed", "processes timed out",
            ])
            with self.subTest("probe message"):
                self.assertNotIn("sensitive", json.dumps(snap))
            with self.subTest("operator timing"):
                self.assertGreaterEqual(snap["phase_elapsed_ms"], 0)

    def test_early_init_failure_without_page_session_still_captures_system_diagnostics(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            chromium = self._write_fake_chromium(root, node, """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') {
      send({id, result: {targetId: 't-early'}});
    } else if (method === 'Target.attachToTarget') {
      send({id, error: {message: 'attach target failed'}});
    } else if (method === 'Target.getTargets') {
      send({id, result: {targetInfos: [{targetId: 't-early', type: 'page', attached: false, url: 'about:blank'}]}});
    } else if (method === 'Browser.getWindowForTarget') {
      send({id, result: {windowId: 7, bounds: {left: 0, top: 0, width: 1280, height: 900, windowState: 'normal'}}});
    } else if (method === 'SystemInfo.getInfo') {
      send({id, result: {gpu: {
        featureStatus: {gpu_compositing: 'disabled_software', opengl: 'disabled_off',
                        rasterization: 'disabled_software', vulkan: 'disabled_off'},
        auxAttributes: {softwareRendering: true}
      }}});
    } else if (method === 'SystemInfo.getProcessInfo') {
      send({id, result: {processInfo: [{type: 'browser'}, {type: 'gpu'}]}});
    } else if (method === 'Browser.close') {
      send({id, result: {}});
      process.exit(0);
    } else {
      send({id, result: {}});
    }
  }
});
""")
            settings = root / "settings.json"
            settings.write_text(json.dumps({
                "mode": "proxy-only", "scenario": "tls-resource", "headed": True,
                "port": 0, "proxy": "http://127.0.0.1:1",
                "chromium": str(chromium), "profile": str(root / "profile"), "output": str(root),
                "probe_protocols": [],
                "hosts": {"page": "page.example", "cdn": "cdn.example", "third": "third.example"},
                "paths": {"script": "/script.js", "style": "/style.css", "image": "/image.png",
                          "root": "/root.png", "third": "/third.png"},
            }))
            driver = Path(__file__).with_name("driver.mjs")
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            record = json.loads((root / "browser.json").read_bytes())
            self.assertEqual(record["failure"], "attach target failed")
            snap = record["failure_snapshot"]
            self.assertNotIn("dom", snap)
            self.assertEqual(snap["probe_errors"], [])
            self.assertEqual(snap["compositor"]["gpu_compositing"], "disabled_software")
            self.assertEqual(snap["processes"], {"total": 2, "by_type": {"browser": 1, "gpu": 1}})

    def test_tls_post_init_failure_includes_compositor_and_process_diagnostics(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            chromium = self._write_fake_chromium(root, node, """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method, params} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Target.createTarget') {
      send({id, result: {targetId: 't-tls'}});
    } else if (method === 'Target.attachToTarget') {
      send({id, result: {sessionId: 's-tls'}});
    } else if (method === 'Runtime.evaluate' && params?.expression === 'document.visibilityState') {
      send({id, result: {result: {value: 'visible'}}});
    } else if (method === 'Runtime.evaluate' && (params?.expression || '').includes('requestAnimationFrame')) {
      send({id, result: {result: {value: true}}});
    } else if (method === 'Page.navigate') {
      send({id, error: {message: 'post-init tls navigation error'}});
    } else if (method === 'SystemInfo.getInfo') {
      send({id, result: {gpu: {
        featureStatus: {gpu_compositing: 'disabled_software', opengl: 'disabled_off',
                        rasterization: 'disabled_software', vulkan: 'disabled_off'},
        auxAttributes: {softwareRendering: true, glRenderer: 'sensitive-gpu'}
      }}});
    } else if (method === 'SystemInfo.getProcessInfo') {
      send({id, error: {message: 'process probe failed ?tag=sensitive'}});
    } else if (method === 'Browser.close') {
      send({id, result: {}});
      process.exit(0);
    } else {
      send({id, result: {result: {value: null}}});
    }
  }
});
""")
            settings = root / "settings.json"
            settings.write_text(json.dumps({
                "mode": "proxy-only", "scenario": "tls-resource", "headed": True,
                "port": 0, "proxy": "http://127.0.0.1:1",
                "chromium": str(chromium), "profile": str(root / "profile"), "output": str(root),
                "probe_protocols": [],
                "hosts": {"page": "page.example", "cdn": "cdn.example", "third": "third.example"},
                "paths": {"script": "/script.js", "style": "/style.css", "image": "/image.png",
                          "root": "/root.png", "third": "/third.png"},
            }))
            driver = Path(__file__).with_name("driver.mjs")
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            record = json.loads((root / "browser.json").read_bytes())
            self.assertEqual(record["assertions"], "fail")
            tls_snap = record["tls"]["failure_snapshot"]
            self.assertEqual(tls_snap["compositor"], {
                "gpu_compositing": "disabled_software",
                "opengl": "disabled_off",
                "rasterization": "disabled_software",
                "vulkan": "disabled_off",
                "software_rendering": True,
            })
            self.assertEqual(tls_snap["probe_errors"], ["processes failed"])
            self.assertNotIn("sensitive", json.dumps(tls_snap).lower())


class ProcessTimeoutReportingTests(unittest.TestCase):
    def stalled_process(self, root):
        process = Process.__new__(Process)
        process.output = root / "driver"
        process.signal_grace_seconds = 20
        process.output_lock = threading.Lock()
        process.buffers = {"stdout": bytearray(b"x" * 65536),
                           "stderr": bytearray(b"generated launch failure\n")}
        process.counts = {"stdout": 80000, "stderr": len(process.buffers["stderr"])}
        process.read_errors = {}
        signals, waits = [], []
        timeout = subprocess.TimeoutExpired(["generated-supervisor"], 26)
        def wait(timeout):
            waits.append(timeout)
            raise failure
        failure = timeout
        process.process = SimpleNamespace(poll=lambda: None, send_signal=signals.append,
                                          wait=wait, returncode=None)
        return process, signals, waits, failure

    def test_timeout_preserves_bounded_snapshots_without_claiming_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process, signals, waits, failure = self.stalled_process(root)
            # A stale positive witness cannot certify a still-running owner.
            process.output.with_suffix(".cleanup.json").write_text('{"cleanup_complete":true}')
            with self.assertRaisesRegex(RuntimeError, "did not complete descendant cleanup") as raised:
                process.stop()
            self.assertIs(raised.exception.__cause__, failure)
            self.assertEqual(signals, [signal.SIGTERM])
            self.assertEqual(waits, [26])
            self.assertEqual(process.output.with_suffix(".stdout").read_bytes(), b"x" * 65536)
            self.assertEqual(process.output.with_suffix(".stderr").read_bytes(), b"generated launch failure\n")
            record = json.loads(process.output.with_suffix(".process.json").read_bytes())
            self.assertTrue(record["supervisor_timeout"])
            self.assertIsNone(record["exit_code"])
            self.assertFalse(record["streams_drained"])
            self.assertEqual(record["cleanup"], {"cleanup_complete": False})
            self.assertEqual(record["streams"]["stdout"],
                             {"total_bytes": 80000, "retained_bytes": 65536, "truncated": True})
            for suffix in (".stdout", ".stderr", ".process.json"):
                self.assertEqual(process.output.with_suffix(suffix).stat().st_mode & 0o777, 0o600)

    def test_timeout_remains_primary_when_one_stream_cannot_be_saved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process, signals, _, failure = self.stalled_process(root)
            original = Path.write_bytes
            def fail_stdout(path, data):
                if path == process.output.with_suffix(".stdout"):
                    raise OSError(errno.EIO, "generated stream save failure")
                return original(path, data)
            with patch.object(Path, "write_bytes", fail_stdout), self.assertRaises(RuntimeError) as raised:
                process.stop()
            self.assertIs(raised.exception.__cause__, failure)
            self.assertIn("did not complete descendant cleanup", str(raised.exception))
            self.assertIn("generated stream save failure", str(raised.exception))
            self.assertEqual(signals, [signal.SIGTERM])
            self.assertEqual(process.output.with_suffix(".stderr").read_bytes(), b"generated launch failure\n")
            record = json.loads(process.output.with_suffix(".process.json").read_bytes())
            self.assertFalse(record["cleanup"]["cleanup_complete"])
            self.assertIn("stdout", record["evidence_errors"][0])

    def test_timeout_remains_primary_when_failure_record_cannot_be_saved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process, signals, _, failure = self.stalled_process(root)
            with patch("run.write_json", side_effect=OSError(errno.EIO, "generated record save failure")), \
                    self.assertRaises(RuntimeError) as raised:
                process.stop()
            self.assertIs(raised.exception.__cause__, failure)
            self.assertIn("generated record save failure", str(raised.exception))
            self.assertEqual(signals, [signal.SIGTERM])
            self.assertTrue(process.output.with_suffix(".stdout").is_file())
            self.assertTrue(process.output.with_suffix(".stderr").is_file())


if __name__ == "__main__":
    unittest.main()
