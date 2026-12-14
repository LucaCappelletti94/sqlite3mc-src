//! Incremental auto-vacuum databases stay intact under every cipher.

use sqlite3mc_src_smoke::exchange::{auto_vacuum, CIPHERS};
use std::path::Path;

#[test]
fn keeps_incremental_auto_vacuum_intact() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("auto-vacuum");
    // A file left by an earlier run would skip the creation under test.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (cipher, pragmas) in CIPHERS {
        let name = dir.join(format!("{cipher}.db"));
        auto_vacuum(name.to_str().unwrap(), pragmas);
    }
}
