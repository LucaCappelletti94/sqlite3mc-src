//! `write DIR` creates `native-<cipher>.db` for every cipher, `read DIR PREFIX` checks the `PREFIX-<cipher>.db` Wasm wrote.

use sqlite3mc_src_smoke::exchange;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (write, dir, prefix) = match args.as_slice() {
        [command, dir] if command == "write" => (true, dir, "native"),
        [command, dir, prefix] if command == "read" => (false, dir, prefix.as_str()),
        _ => panic!("usage: interop write DIR | interop read DIR PREFIX"),
    };
    let marker = if write {
        // Files of an earlier run must never pass for this one's.
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        exchange::NATIVE
    } else {
        exchange::WASM
    };
    for (cipher, pragmas) in exchange::CIPHERS {
        let name = format!("{dir}/{prefix}-{cipher}.db");
        if write {
            exchange::write(&name, pragmas, marker);
        }
        let bytes = std::fs::read(&name).unwrap_or_else(|e| panic!("{name}: {e}"));
        exchange::check(&name, &bytes, pragmas, marker);
    }
}
