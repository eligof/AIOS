//! AIOS generations: ids, `@gens` entry names, UKI file names, metadata and GC policy.

mod gc;
mod id;
mod meta;
mod uki;

pub use gc::gc_select;
pub use id::{gen_from_cmdline, next_id, parse_gen_dir, parse_image_tmp, GenId, MAX_GEN};
pub use meta::GenerationMeta;
pub use uki::{Counter, Flavor, UkiName};
