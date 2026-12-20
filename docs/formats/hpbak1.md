# HPBAK1 — HallPass sealed backup object format

Status: **implemented and tested** (`internal/backup/sealed.go`; v2 added by ADR-0071). **Not externally reviewed.** An external cryptographic
review is recommended before 1.0, together with HPREC1 (DECISIONS.md R-02).

Header versions: **1** (plain framing) and **2** (zstd-compressed payload, ADR-0071). New writers write version 2 for the
database snapshot and version 1 for the manifest; readers read both.

HPBAK1 seals the two objects of a remote backup that are not already ciphertext: the database snapshot and the
backup manifest (ADR-0054). Recording segments are uploaded as HPREC1 files and are not wrapped again.
The key words MUST, MUST NOT and SHOULD are used as in RFC 2119.

## 1. Layout

```
offset  size        field
0       8           magic = "HPBAK1\n\0"   (48 50 42 41 4b 31 0a 00)
8       4           header_len (u32 big-endian), 1..4096
12      header_len  header: JSON object (§2)
12+N    …           frames (§4), back to back until end of object
```

`H = SHA-256(magic || header_len || header)` is the associated data of every frame.

## 2. Header

A JSON object. The members depend on the version `v`; a reader MUST reject any member that is not defined for the
object's `v`, and any missing member that is required for it:

| Member | Type | v1 | v2 | Meaning |
|---|---|---|---|---|
| `v` | number | required (`1`) | required (`2`) | The header version. |
| `kind` | string | required | required | `database` or `manifest`. |
| `backup_id` | string | required | required | The backup this object belongs to (`bkp_…`). |
| `kek_id` | string | required | required | Non-secret identifier of the KEK that wrapped the data key (as in `keyring_keys.wrap_kek_id`). |
| `salt` | base64 | required | required | 16 random bytes. |
| `wrapped_dek` | base64 | required | required | The 32-byte data key wrapped by the KEK (§3). |
| `comp` | string | MUST be absent | required, exactly `"zstd"` | Compression applied to the payload before framing (§4.1). `"none"`, an empty value and any other value are invalid. |

The header is not secret. A reader MUST check `kind` and `backup_id` against what it expects, so that an object cannot
be presented as another backup's or as the other kind.

The header is parsed **before** anything is authenticated: a reader reads `v` and `comp` from bytes that are not yet
trusted. What authentication gives is that a changed, removed or added `v` or `comp` fails to open frame 0 (the header
hash `H` is the AAD of every frame), so nothing is decompressed or interpreted under a tampered header: the
decompressor only ever receives plaintext that has been authenticated under the header the reader parsed.

## 3. Keys

- A writer generates a fresh 32-byte data key (DEK) and salt per object from a CSPRNG.
- The DEK is wrapped with the KEK's key wrapper (`LocalKEK`: AES-256-GCM, random 96-bit nonce, `nonce || ciphertext`)
  with associated data `"hallpass/bak/dek/v1|" + kind + "|" + backup_id`.
- The payload key is `K = HKDF-SHA256(ikm = DEK, salt = salt, info = "hallpass/bak/payload/v1")`, 32 bytes, used
  with ChaCha20-Poly1305.
- The DEK is never stored in the database: the database snapshot is the object being protected, so a key kept in it
  could not open it. Opening an HPBAK1 object needs only the KEK, like `hallpass restore`.

## 4. Frames

Each frame is `ct_len (u32 big-endian) || ciphertext`, where `ciphertext = ChaCha20-Poly1305-Seal(K, nonce_i,
plaintext_i, H)` and `16 <= ct_len <= 65536 + 16`.

- `nonce_i = BE88(i) || flag`: an 11-byte big-endian frame counter starting at 0 and one flag byte, `1` on the final
  frame and `0` otherwise (the STREAM construction, as in HPREC1).
- Every frame except the final one carries exactly 65536 bytes of plaintext. The final frame carries 0 to 65536 bytes;
  an empty object is one final frame with an empty plaintext.
- A reader opens frame `i` with flag `0`, and if that fails with flag `1`. A non-final frame shorter than 65536 bytes
  MUST be rejected. Data after the final frame MUST be rejected. An object that ends before a final frame MUST be
  rejected as truncated.
- A reader MUST NOT release the plaintext as trustworthy until it has read to the end of the final frame.

### 4.1 Compression (v2)

- In v2 the concatenated frame plaintext is one zstd stream (RFC 8878), and the object's content is its decompressed
  output. A writer SHOULD use zstd level 3 (`SpeedDefault`), one encoder thread and an 8 MiB window; the reference
  writer does. The compressed stream is cut into frames as in §4; frames are never compressed one by one.
- A reader MUST decompress only plaintext that has been authenticated, and MUST bound the decoder: the reference
  reader refuses a window above 32 MiB, runs one decoder thread in low-memory mode and caps decoder memory at
  64 MiB. A caller MUST also bound the decompressed output by what it expects (a restore reads the size from the sealed
  manifest and stops at that size plus one byte).
- **A v2 reader MUST read the sealed stream to its end.** A zstd decoder can report the end of its stream without
  reading further (for example when the stream ends exactly at the end of a frame). After the zstd end the reader MUST
  keep reading the sealed stream until `io.EOF` and MUST fail with the truncation or trailing-data error on anything
  else: any further plaintext, a missing final frame, or frames after the final one. The guarantees of §4 against
  truncation and appended data hold for v2 only because of this rule.
- A zstd error, an incomplete zstd stream or bytes that follow the zstd stream inside the sealed plaintext MUST be
  reported as an invalid object.

## 5. Versioning

- A reader MUST reject a header version it does not implement, and SHOULD say so by name (the reference reader
  reports "unsupported HPBAK1 header version N") before it looks at the other members, which may differ.
- A reader MUST reject members that are not defined for the `v` it reads (§2).
- **What a new version may change (amendment of ADR-0071).** A change that only **adds a header member, bumps `v` and is
  covered by `H`** keeps the magic: the framing, the labels, the frame size and the primitives are unchanged, so one
  framing reader serves every version, and an old reader refuses the new version by the rule above instead of
  misreading it.
- **Boundary.** Anything else needs a new magic (`HPBAK2`): a change to the layout, the labels (`hallpass/bak/…`), the
  frame size or the primitives, and any change that an old reader would **not** reject (a new member that old readers
  would accept and ignore, or a behaviour change under an unchanged `v`). A header version is never reused with a
  different meaning.
- Version history: **v1** — plain framing. **v2** — adds `comp` (`zstd`).

## 6. Design choices

- **Same construction as HPREC1.** One STREAM implementation pattern and one review covers both formats.
- **One magic for v1 and v2.** The header is authenticated by the frames, so a second magic would only add a second
  parser. The DEK-wrap associated data does not bind `v`: that is harmless, because every object has a fresh DEK and
  every frame binds the whole header.
- **KEK-wrapped DEK instead of a keyring purpose key.** Keyring purpose keys live in the database (wrapped by the KEK),
  which is exactly what the database snapshot contains, so they cannot protect it.
- **Bound to backup and kind.** The DEK's associated data names both, and the reader checks the header, so objects
  cannot be swapped between backups or kinds without detection. Each manifest lists the SHA-256 of every file of its
  backup, so the other objects are bound to it too.
