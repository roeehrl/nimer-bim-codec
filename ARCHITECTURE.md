# Architecture

`nimer-bim-codec` is structured as a layered, deterministic pipeline with strict memory and bounds guards on untrusted binary inputs:

1. **Container Layer (`cfbf.rs`, `paging.rs`, `dual_store.rs`)**
   - Parses and emits `[MS-CFB]` v3 (`512` B) and v4 (`4096` B) compound files with DIFAT/FAT/MiniFAT validation and balanced UTF-16LE BST directories.
   - Decodes paged gzip streams with per-page IEEE CRC-32 checks as well as standalone gzip/zlib/raw streams.
   - `DualStore` captures original stream bytes and SHA-256 digests so untouched streams and opaque partitions stay bit-identical on patch writes.

2. **Metadata & Schema Layer (`metadata.rs`, `schema.rs`, `diff.rs`)**
   - Refuses encrypted or rights-managed containers without attempting decryption.
   - Extracts `BasicFileInfo`, embedded PNG previews, `TransmissionData` external links, and `PartAtom` XML catalogs.
   - Compiles `Formats/Latest` dynamically at runtime and supports anonymized structural `schema-diff` reporting.

3. **Element & Geometry Layer (`db.rs`, `grep.rs`, `regen.rs`)**
   - Handles `12`/`28`/`40`-byte `Global/ElemTable` records and both 32-bit and 64-bit element IDs.
   - Converts lengths cleanly between decimal feet (`0.3048 m`) and metres Z-up.
   - Evaluates five solid primitives (`Extrusion`, `Blend`, `Revolve`, `Sweep`, `SweptBlend`) and bounded family formulas.
   - `apply_patch_ops` recomputes only the dirty dependency subgraph (touched elements, hosted openings, and L/T-joined neighbor walls) while refusing partial edits to opaque records.

4. **Lowering, Writing, Verification & Export (`adapters.rs`, `writer.rs`, `verify.rs`, `export.rs`)**
   - Lowers container elements into a canonical JSON document with storey levels, walls, openings, slabs, roofs, stairs, railings, spaces, fixtures, opaque records, and 2D plan projections.
   - Gates direct binary writes to verified format years (`2018..=2027`), automatically detaches workshared files, and runs mandatory in-process read-back verification before returning bytes.
   - Exports IFC4 STEP (configurable property set name, default `Pset_SourceProvenance`), binary glTF 2.0 (`.glb`), and 2D SVG.

5. **Interfaces (`bin/nimer-bim-codec.rs`, `wasm.rs`)**
   - Single-binary CLI with JSON reporting (`inspect`, `read`, `patch`, `write`, `convert`, `schema-diff`, `validate`).
   - Optional WebAssembly feature (`wasm`) exposing typed byte/JSON entrypoints for browser workers.
