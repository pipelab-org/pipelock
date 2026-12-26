# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""A minimal VNC client for the contained-display check. Standard library only.

It speaks RFB 3.8 with no authentication and raw pixels, which is what
``pipelock contain view`` serves on its local Unix socket.
"""

import socket
import struct


class RFBError(Exception):
    pass


class RFBClient:
    def __init__(self, path, timeout=10):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(timeout)
        try:
            self.socket.connect(str(path))
            self._handshake()
        except BaseException:
            self.socket.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.socket.close()

    def _read(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.socket.recv(min(size - len(data), 1 << 16))
            if not chunk:
                raise RFBError("the display closed the connection")
            data += chunk
        return bytes(data)

    def _handshake(self):
        version = self._read(12)
        if not version.startswith(b"RFB 003."):
            raise RFBError("the socket did not answer as a VNC display")
        self.socket.sendall(b"RFB 003.008\n")
        kinds = self._read(self._read(1)[0])
        if 1 not in kinds:
            raise RFBError("the display asked for authentication this client does not support")
        self.socket.sendall(b"\x01")
        if struct.unpack(">I", self._read(4))[0] != 0:
            raise RFBError("the display refused the connection")
        self.socket.sendall(b"\x01")  # Shared: never disconnect another viewer.
        self.width, self.height = struct.unpack(">HH", self._read(4))
        self._read(16)
        self._read(struct.unpack(">I", self._read(4))[0])
        # 32-bit little-endian true colour, so a pixel is the bytes B, G, R, 0.
        self.socket.sendall(struct.pack(">BxxxBBBBHHHBBBxxx", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
        self.socket.sendall(struct.pack(">BxHi", 2, 1, 0))

    def frame(self):
        """Return one complete frame as bytes, four per pixel."""
        self.socket.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, self.width, self.height))
        pixels, covered = bytearray(self.width * self.height * 4), 0
        while covered < self.width * self.height:
            kind = self._read(1)[0]
            if kind == 0:
                for _ in range(struct.unpack(">xH", self._read(3))[0]):
                    x, y, w, h, encoding = struct.unpack(">HHHHi", self._read(12))
                    if encoding != 0 or x + w > self.width or y + h > self.height:
                        raise RFBError("the display sent an unexpected rectangle")
                    data = self._read(w * h * 4)
                    for row in range(h):
                        at = ((y + row) * self.width + x) * 4
                        pixels[at:at + w * 4] = data[row * w * 4:(row + 1) * w * 4]
                    covered += w * h
            elif kind == 1:
                self._read(3)
                self._read(struct.unpack(">H", self._read(2))[0] * 6)
            elif kind == 3:
                self._read(struct.unpack(">xxxI", self._read(7))[0])
            elif kind != 2:
                raise RFBError("the display sent an unexpected message")
        return bytes(pixels)

    def share(self, rgb, frame=None):
        """Fraction of the screen showing exactly this colour."""
        frame = frame or self.frame()
        wanted = bytes(reversed(rgb))
        hits = sum(frame[at:at + 3] == wanted for at in range(0, len(frame), 4 * 7))
        return hits / (len(frame) // (4 * 7))

    def click(self, x, y):
        for buttons in (0, 1, 0):
            self.socket.sendall(struct.pack(">BBHH", 5, buttons, x, y))

    def key(self, symbol):
        for down in (1, 0):
            self.socket.sendall(struct.pack(">BBxxI", 4, down, symbol))
