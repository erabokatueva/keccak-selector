//! Command line front end for the selector tool.

mod keccak;
mod selector;

use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::process::ExitCode;

use selector::{parse_signature, selector_hex};

const USAGE: &str = "usage: selector [--json] [--file <path>] <signature>...";

struct Options {
    json: bool,
    file: Option<String>,
    signatures: Vec<String>,
}

fn parse_args(args: Vec<String>) -> Result<Options, String> {
    let mut options = Options { json: false, file: None, signatures: Vec::new() };
    let mut rest = args.into_iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--json" => options.json = true,
            "--file" => {
                let path = rest.next().ok_or_else(|| "--file needs a path".to_string())?;
                options.file = Some(path);
            }
            "--help" | "-h" => return Err(String::new()),
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {}", flag)),
            value => options.signatures.push(value.to_string()),
        }
    }
    if options.signatures.is_empty() && options.file.is_none() {
        return Err("no signatures given".to_string());
    }
    Ok(options)
}

fn read_signatures(path: &str) -> Result<Vec<String>, String> {
    let file = File::open(path).map_err(|err| format!("cannot open {}: {}", path, err))?;
    let mut signatures = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|err| format!("line {}: {}", index + 1, err))?;
        let text = line.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        signatures.push(text.to_string());
    }
    Ok(signatures)
}

fn render_json(rows: &[(String, String)]) -> String {
    let mut out = String::from("{\"selectors\":[");
    for (index, (signature, selector)) in rows.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"signature\":\"{}\",\"selector\":\"0x{}\"}}",
            signature, selector
        ));
    }
    out.push_str("]}");
    out
}

fn run(options: Options) -> Result<(), String> {
    let mut inputs = options.signatures;
    if let Some(path) = options.file.as_deref() {
        inputs.extend(read_signatures(path)?);
    }
    if inputs.is_empty() {
        return Err("no signatures found".to_string());
    }

    let mut rows = Vec::new();
    let mut rejected = 0usize;
    for raw in &inputs {
        match parse_signature(raw) {
            Ok(signature) => rows.push((signature.canonical(), selector_hex(&signature))),
            Err(err) => {
                rejected += 1;
                eprintln!("rejected {}: {}", raw, err);
            }
        }
    }

    if options.json {
        println!("{}", render_json(&rows));
    } else {
        for (signature, selector) in &rows {
            println!("0x{}  {}", selector, signature);
        }
    }

    if rejected > 0 {
        Err(format!("{} signature(s) rejected", rejected))
    } else {
        Ok(())
    }
}

fn main() -> ExitCode {
    match parse_args(env::args().skip(1).collect()) {
        Ok(options) => match run(options) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("error: {}", message);
                ExitCode::from(2)
            }
        },
        Err(message) if message.is_empty() => {
            println!("{}", USAGE);
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {}", message);
            eprintln!("{}", USAGE);
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    #[test]
    fn collects_flags_and_signatures() {
        let options =
            parse_args(vec!["--json".to_string(), "transfer(address,uint256)".to_string()])
                .expect("valid arguments");
        assert!(options.json);
        assert_eq!(options.signatures, vec!["transfer(address,uint256)"]);
        assert!(options.file.is_none());
    }

    #[test]
    fn rejects_unknown_flags_and_empty_runs() {
        assert!(parse_args(vec!["--nope".to_string()]).is_err());
        assert!(parse_args(Vec::new()).is_err());
    }
}
