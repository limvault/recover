//! The recovery program. See `limvault_recover::cli`.
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(_), Some(path)) = (args.first(), args.get(1)) else {
        eprintln!("usage: recover info|key|sign <package file> [options]; the recovery phrase and the password come on standard input, one per line");
        std::process::exit(2);
    };
    let package = std::fs::read(path).unwrap_or_else(|e| {
        eprintln!("cannot read the package: {e}");
        std::process::exit(1);
    });
    let mut secrets = String::new();
    std::io::stdin().read_to_string(&mut secrets).ok();
    // The command, then the options; the file name is not one of them.
    let mut rest = vec![args[0].clone()];
    rest.extend(args[2..].iter().cloned());
    match limvault_recover::cli::run(&rest, &package, &secrets) {
        Ok(out) => print!("{out}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
