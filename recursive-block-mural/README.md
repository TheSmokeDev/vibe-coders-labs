# Recursive Block Mural (`ord 0.29.1`)

Open-Source Kit #1 for **Vibe Coders: Genesis** (Parent Inscription `#126739508`, ID `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`).

`inscription.html` is a single, self-contained (< 18 KB uncompressed) recursive Bitcoin inscription with zero external URLs, zero CDN fonts, and strict `ord` iframe CSP safety. Every new Bitcoin block mutates the underground dark streetwear HTML5 Canvas graffiti mural deterministically from live block header hex bytes returned by `ord 0.29.1`.

## Quick Start (Local Preview)

Zero dependencies required (Node.js 18+):

```bash
npm run preview
# Serves inscription.html + full ord 0.29.1 mock recursive API at http://127.0.0.1:4301
```

Override the port with `--port` or `PORT`:

```bash
node preview-server.mjs --port 4321
```

Run the automated test suite:

```bash
npm test
```

You can also open `inscription.html` directly from disk (`file://`) with zero server running. It automatically detects standalone mode, skips network fetches to prevent console errors, displays a `SIMULATED BLOCK` badge, and renders deterministic sample mainnet blocks.

## Inscribing on Bitcoin Mainnet (`ord 0.29.1`)

Inscribe `inscription.html` as a child of Vibe Coders: Genesis Parent `#126739508` using `ord 0.29.1` (wallet must hold the parent UTXO when creating an official parent-child provenance inscription):

```bash
ord wallet inscribe \
  --fee-rate <SATS_PER_VBYTE> \
  --parent c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0 \
  inscription.html
```

To inscribe an independent remix without parent-child provenance (still reading live Genesis children recursively via `/r/children/...`), omit `--parent`:

```bash
ord wallet inscribe --fee-rate <SATS_PER_VBYTE> inscription.html
```

## How `/r/block/<QUERY>` Works in `ord 0.29.1`

`ord 0.29.1` introduces the recursive `/r/block/<QUERY>` endpoint, where `<QUERY>` is either a block height (for example `/r/block/900000`) or a 64-character lowercase block hash. The endpoint returns the raw serialized Bitcoin block encoded as hexadecimal bytes.

`inscription.html` combines four `/r/*` recursive JSON endpoints plus `/content/<childId>`:

| Endpoint | Purpose |
| --- | --- |
| `/r/blockheight` | Fetches live chain tip height and polls for newly mined blocks |
| `/r/blockhash/<height>` | Fetches the 64-char display-order block hash for the active height |
| `/r/block/<height>` | Fetches raw serialized block hex (new in `ord 0.29.1`) |
| `/r/children/c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0` | Loads paginated Genesis & Wave 02 child IDs (100/page, up to 10,000 children; skips self and non-image utility children) |
| `/content/<childId>` | Displays the block-selected Genesis Vibe Coder inside the taped street-photo frame |

### Parsing the 80-Byte Bitcoin Block Header

The first 160 hex characters (80 bytes) of `/r/block/<height>` are the standard little-endian Bitcoin block header, followed immediately by the CompactSize VarInt transaction count and serialized transactions:

| Byte Offset | Hex Slice | Field | Mural Effect |
| --- | --- | --- | --- |
| `0..3` | `0..8` | `version` (uint32 LE) | Shifts palette selection and telemetry readout |
| `4..35` | `8..72` | `prevBlockHash` (32B, reversed for display) | Positions aerosol mist clouds across the brick wall |
| `36..67` | `72..136` | `merkleRoot` (32B, reversed for display) | Drives palette selection and the 32-column neon skyline equalizer |
| `68..71` | `136..144` | `timestamp` (uint32 LE Unix epoch) | Mixed into the deterministic PRNG seed and UTC telemetry strip |
| `72..75` | `144..152` | `bits` (uint32 LE compact target) | Drives the graffiti tag slant angle and compact difficulty telemetry readout |
| `76..79` | `152..160` | `nonce` (uint32 LE PoW nonce) | Seeds paint drips, splatter geometry, and featured Genesis Child selection |
| `80+` | `160..` | VarInt `txCount` + raw tx bytes | Displayed in telemetry strip and Block Hash Inspector |

## Interactive Controls

| Action | Button | Keyboard / Pointer |
| --- | --- | --- |
| Previous Block | `<- PREV` | `ArrowLeft` |
| Next Block | `NEXT ->` | `ArrowRight` |
| Jump to Chain Tip | `LIVE TIP` | `L` |
| Trigger Aerosol Spray Burst | `SPRAY` | `Space` or click/drag on canvas |
| Toggle Block Hash Inspector | `HEX` | `I` or `H` (`Esc` to close) |

## Files

- `inscription.html`: Self-contained recursive inscription (< 18 KB, zero external requests)
- `preview-server.mjs`: Zero-dependency local `ord 0.29.1` mock server loading real 150 Genesis children from `genesis-collection.json`
- `test.mjs`: Automated verification suite (byte budget, CSP/URL audit, dash audit, live endpoint tests)
- `package.json`: ESM scripts (`npm run preview`, `npm test`)
