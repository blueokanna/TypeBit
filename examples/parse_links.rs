//! Print the transfer type for each URI supplied on the command line.

fn main() -> std::process::ExitCode {
    let mut status = std::process::ExitCode::SUCCESS;
    for uri in std::env::args().skip(1) {
        match typebit::links::parse_link(&uri) {
            Ok(link) => println!("{}", link.kind()),
            Err(e) => {
                eprintln!("{e}");
                status = std::process::ExitCode::FAILURE;
            }
        }
    }
    status
}
