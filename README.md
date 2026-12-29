# nimer-bim-codec

Standalone, open-source Rust and WebAssembly engine for inspecting, reading, projecting, exporting, and performing surgical delta patches on `[MS-CFB]` BIM containers (`.rvt`, `.rfa`, `.rte`).

## Capabilities

- **`[MS-CFB]` container codec** (`v3` 512-byte and `v4` 4096-byte sectors) with multi-sector DIFAT, FAT, MiniFAT, mini-stream handling, deterministic BST directory serialization, and strict cycle/bounds validation.
- **Paged compression framing** (`NPGE` 65,249-byte gzip pages with IEEE CRC-32) plus automatic detection for direct gzip, zlib, and raw streams.
- **Metadata extraction**: `BasicFileInfo` (version year, build, GUIDs, worksharing state, save counter), embedded PNG previews, `TransmissionData` external reference graphs, and `PartAtom` family catalogs.
- **Dynamic schema compilation**: parses `Formats/Latest` at runtime so appended fields and new classes remain readable without recompiling.
- **Anonymized `schema-diff`**: outputs strictly structural schema and record-layout deltas with zero user text or coordinates.
- **Element database**: supports `12`, `28`, and `40`-byte `Global/ElemTable` records with both 32-bit and 64-bit element IDs.
- **Geometry & 2D cut-plane projection**: `GRep` prism generation, all five family solid primitives (`Extrusion`, `Blend`, `Revolve`, `Sweep`, `SweptBlend`), bounded family formula evaluation, and 2D floor-plan line/arc projection.
- **Surgical delta writer & verification**:
  - Verified direct binary writes for format years `2018..=2027`.
  - Bit-identical retention of untouched streams and opaque partitions via `DualStore`.
  - Automatic worksharing detach on write to a standalone copy.
  - Mandatory in-process read-back verification checking CFBF structure, CRC-32s, untouched stream SHA-256 digests, and element invariants.
- **Open-format exporters**: IFC4 STEP (configurable `--pset-name`, defaulting to `Pset_SourceProvenance`), binary glTF 2.0 (`.glb`), and 2D SVG.

## Build & Test

```sh
cargo test --all-targets
cargo build --release
cargo build --target wasm32-unknown-unknown --features wasm --profile wasm-release
```

## CLI Usage

```sh
nimer-bim-codec inspect model.rvt
nimer-bim-codec read model.rvt --out canonical.json
nimer-bim-codec patch model.rvt --ops ops.json --out patched.rvt
nimer-bim-codec write canonical.json --out out.rvt --year 2026
nimer-bim-codec convert model.rvt --format ifc4 --out model.ifc
nimer-bim-codec schema-diff old.rvt new.rvt
nimer-bim-codec validate model.rvt
```

## Safety & Warranty Notice

This software is provided **"AS IS"**, without warranty of any kind, under the Apache License, Version 2.0. It is **not** licensed architectural, structural, fire-safety, shelter, MEP, or building-code compliance software. Do not rely on its output for permitting, construction, or life-safety decisions without independent verification by a qualified licensed professional. Always keep backups of original files and verify modified files in your target authoring software before downstream use. See [DISCLAIMER.md](DISCLAIMER.md) and [NOTICE](NOTICE).

## License

Licensed under the Apache License, Version 2.0 (`LICENSE`).
