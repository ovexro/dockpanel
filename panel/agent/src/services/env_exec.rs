//! `dockpanel-agent --env-exec <file> -- <program> [args…]`: load a site's
//! `.env` as the user the app already runs as, then become the app.
//!
//! The unit used to say `EnvironmentFile=`, which PID1 reads as root. The file
//! belongs to the site's owner, who can make it a symlink to any file on the
//! host and read the result from the app's own environment.

use std::io::Read;
use std::os::unix::process::CommandExt;

pub const FLAG: &str = "--env-exec";

/// Larger than any real `.env`; the file is the tenant's, so it is bounded.
const MAX_BYTES: u64 = 1024 * 1024;

/// `KEY=value` pairs, by the rules `EnvironmentFile=` applied: `#` and `;`
/// comment lines, optional quotes (which may span lines), backslash escapes and
/// continuations, and no `export` or variable expansion.
pub fn parse(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let Some(&first) = chars.peek() else { break };
        if first == '#' || first == ';' {
            while chars.next().is_some_and(|c| c != '\n') {}
            continue;
        }
        let mut key = String::new();
        let mut has_value = false;
        for c in chars.by_ref() {
            match c {
                '=' => {
                    has_value = true;
                    break;
                }
                '\n' => break,
                c => key.push(c),
            }
        }
        if !has_value {
            continue;
        }
        while chars.next_if(|c| *c == ' ' || *c == '\t').is_some() {}

        let mut value = String::new();
        // Length up to the last character that trailing-space trimming keeps.
        let mut keep = 0;
        while let Some(c) = chars.next() {
            match c {
                '\n' => break,
                '\'' => {
                    for q in chars.by_ref().take_while(|q| *q != '\'') {
                        value.push(q);
                    }
                    keep = value.len();
                }
                '"' => {
                    while let Some(q) = chars.next() {
                        match q {
                            '"' => break,
                            '\\' => match chars.next() {
                                Some('\n') | None => {}
                                Some(e @ ('"' | '\\' | '`' | '$')) => value.push(e),
                                Some(e) => value.extend(['\\', e]),
                            },
                            q => value.push(q),
                        }
                    }
                    keep = value.len();
                }
                '\\' => {
                    if let Some(e) = chars.next().filter(|e| *e != '\n') {
                        value.push(e);
                        keep = value.len();
                    }
                }
                c => {
                    value.push(c);
                    if !c.is_whitespace() {
                        keep = value.len();
                    }
                }
            }
        }
        value.truncate(keep);

        let key = key.trim_end();
        let valid = !key.is_empty()
            && !key.starts_with(|c: char| c.is_ascii_digit())
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid && !value.contains('\0') {
            out.push((key.to_string(), value));
        }
    }
    out
}

fn read_env(path: &str) -> std::io::Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut text = String::new();
    file.take(MAX_BYTES).read_to_string(&mut text)?;
    Ok(text)
}

/// Replace this process with the app. Returns only the exit code of a failure.
/// A missing `.env` is normal; an unreadable one is reported and skipped.
pub fn run(args: &[String]) -> i32 {
    let (Some(file), Some("--"), Some(program)) =
        (args.first(), args.get(1).map(String::as_str), args.get(2))
    else {
        eprintln!("usage: dockpanel-agent {FLAG} <file> -- <program> [args…]");
        return 2;
    };
    // Root would put back exactly what this exists to remove.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("{FLAG} refuses to run as root");
        return 2;
    }
    let vars = match read_env(file) {
        Ok(text) => parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            eprintln!("Not loading {file}: {e}");
            Vec::new()
        }
    };
    let error = std::process::Command::new(program)
        .args(&args[3..])
        .envs(vars)
        .exec();
    eprintln!("Failed to start {program}: {error}");
    127
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn one(text: &str) -> String {
        let vars = parse(text);
        assert_eq!(vars.len(), 1, "{text:?} -> {vars:?}");
        vars[0].1.clone()
    }

    #[test]
    fn plain_quoted_and_escaped_values() {
        assert_eq!(one("A=b"), "b");
        assert_eq!(one("  A =  b c  \n"), "b c");
        assert_eq!(one("A=\"b # c \"\n"), "b # c ");
        assert_eq!(one("A='x\\n$HOME'"), "x\\n$HOME");
        assert_eq!(one("A=\"q\\\"uote \\$ \\n\""), "q\"uote $ \\n");
        assert_eq!(one("A=one\\\ntwo"), "onetwo");
        assert_eq!(one("A=\"line1\nline2\""), "line1\nline2");
        assert_eq!(one("A=x\\ \n"), "x ");
        assert_eq!(one("A=a#b"), "a#b");
        assert_eq!(one("A="), "");
    }

    #[test]
    fn comments_and_non_assignments_are_skipped() {
        let vars = parse("# A=1\n; B=2\nexport C=3\nnot an assignment\n4D=5\nE=6\r\n");
        assert_eq!(vars, vec![("E".to_string(), "6".to_string())]);
    }
}
