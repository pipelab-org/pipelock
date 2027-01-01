# Escrow sidecar format

Pipelock writes version 1 when the configured public key starts with
`mlkem1024p384:`. A 64-hex X25519 key selects the unframed legacy format.

## Version 1

All offsets are zero-based. Integers wider than one byte use big endian.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 32 | ASCII `pipelock-escrow-encrypted-frame` followed by byte `80` hex |
| 32 | 1 | Version `01` |
| 33 | 1 | Suite `01` |
| 34 | 1 | Kind `01` for raw recorder detail or `02` for capture payload |
| 35 | 8 | Byte count of the entire body |
| 43 | 1665 | HPKE encapsulation, 1568 bytes of ML-KEM-1024 ciphertext followed by the 97-byte uncompressed ephemeral P-384 public key |
| 1708 | Variable | AES-256-GCM ciphertext with a 16-byte tag |

Suite 1 uses RFC 9180 HPKE base mode with Go 1.26's MLKEM1024-P384
(KEM `0x0051`), HKDF-SHA384 (KDF `0x0002`), and AES-256-GCM
(AEAD `0x0002`). The body is the result of one HPKE seal at sequence zero.
The authenticated HPKE `info` is the entire 43-byte header, the eight-byte
length of the session ID, the session ID bytes, and the reference bytes.
The raw recorder uses an empty session ID and the basename in `raw_ref`.
Capture uses the stored entry's session ID and its `payload_ref`. Keep these
references when moving, archiving, or compacting evidence. The AEAD uses
empty additional data. Base mode encrypts to a recipient and does not
authenticate a sender. The recorder's separate evidence verification
procedures establish record integrity.

The hybrid public key text contains the prefix followed by hex for the
1568-byte ML-KEM-1024 public key and the 97-byte uncompressed P-384 public key.
The hybrid private key text contains the same prefix followed by hex for
the 32-byte HPKE private seed. The frame suite fixes these encodings and the
HPKE algorithm behavior described above. Readable implementations must
continue to open the fixed suite 1 fixture if upstream APIs change.

## Legacy format

Both legacy formats start with a canonical 32-byte X25519 ephemeral public
key. Its final byte has the high bit clear. Readers select the versioned
format when this bit is set and reject invalid frame markers and unsupported
versions or suites. Readers use just the selected format.

A raw recorder sidecar continues with a 24-byte nonce and the NaCl box
ciphertext. A capture payload sidecar continues with the ciphertext
from NaCl's anonymous box, which derives its nonce from the ephemeral and
recipient public keys. Legacy files use the matching 32-byte X25519 private
key and have no authenticated record reference or explicit body length.
