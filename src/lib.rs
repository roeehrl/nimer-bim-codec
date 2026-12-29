//! `nimer-bim-codec` — clean-room `[MS-CFB]` BIM container reader, dynamic schema
//! compiler, surgical delta writer, anonymized schema-diff analyzer, and 2D/3D projector.

pub mod adapters;
pub mod cfbf;
pub mod db;
pub mod diff;
pub mod dual_store;
pub mod error;
pub mod export;
pub mod grep;
pub mod metadata;
pub mod paging;
pub mod real_rvt;
pub mod regen;
pub mod schema;
pub mod synthetic;
pub mod verify;
pub mod writer;

#[cfg(feature = "wasm")]
pub mod wasm;

pub use adapters::{
    inspect_bim_bytes, read_bim_bytes, BimInspection, CanonicalDocument, FileReport,
};
pub use diff::{schema_diff, SchemaDiffReport};
pub use error::{BimError, BimResult, ErrorCode};
pub use export::{to_glb, to_ifc4, to_svg};
pub use metadata::{is_verified_write_version, VERIFIED_WRITE_VERSIONS};
pub use regen::{apply_patch_ops, eval_family_formula, PatchOp, RegenReport};
pub use writer::{
    patch_bim_bytes, write_bim_bytes, PatchOptions, PatchOutput, PatchSummary, WriteOptions,
};
