# Trowser payloads

Payload sets in this folder appear under **My payloads** in the Request Editor's Fuzz tab and as
`user/<name>` in `GET /api/fuzz/payloads`. Trowser rescans the folder each time the picker opens,
so a file you drop here shows up without a restart. Sub-folders become part of the id
(`api/ids.txt` → `user/api/ids`).

## .txt (SecLists, PayloadsAllTheThings, Burp Intruder, ffuf/wfuzz)

One payload per line, UTF-8 (BOM optional), CRLF or LF.

- Leading and trailing spaces are kept; they are payloads too.
- Blank lines are skipped unless the file has `#! keep-empty: true`.
- A line that is `#` alone or starts with `# ` (hash, space) is a comment. Lines such as
  `#"><script>` or `//evil.com` are payloads.
- Optional header lines at the top:

  ```
  #! name: my-ids
  #! description: Known account ids for BOLA checks
  #! tags: detect, ids
  ```

  The tag `destructive` means the set only runs at safety mode **aggressive**.
- Duplicate lines are removed (order kept).

## .json

For payloads that contain newlines:

```json
{ "name": "multiline", "description": "...", "tags": ["detect"], "payloads": ["a\nb", "c"] }
```

A plain string array (`["a", "b"]`) works too.

## Limits

10 MB per file, 100,000 payloads per set.

## Large collections

Do not copy SecLists here. In the Fuzz tab use **Add folder…** to register a checkout; it is read
in place and listed under **Extra folders** (`ext/<label>/<path>`).
