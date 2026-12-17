//! The CLI sends only the operation arguments. No in-process fallback.
use clap::Subcommand;
use riegel_core::{BrokerRequest, Preset, valid_github_repository};
use std::num::NonZeroU64;

#[derive(Subcommand)]
pub enum Provider {
    /// Verify a user token or list zone names.
    #[command(subcommand)]
    Cloudflare(Cloudflare),
    /// Read repository details or an issue title.
    #[command(subcommand)]
    Github(Github),
    #[command(external_subcommand)]
    Endpoint(Vec<String>),
}

#[derive(Subcommand)]
pub enum Cloudflare {
    /// Check the status of a Cloudflare user token.
    Verify,
    #[command(subcommand)]
    Zones(Zones),
}

#[derive(Subcommand)]
pub enum Zones {
    /// List zone names on the first page.
    List,
}

#[derive(Subcommand)]
pub enum Github {
    #[command(subcommand)]
    Repo(Repo),
    #[command(subcommand)]
    Issue(Issue),
}

#[derive(Subcommand)]
pub enum Repo {
    /// Read repository name, visibility and default branch.
    Get {
        #[arg(value_name = "OWNER/REPO", value_parser = repository)]
        repo: String,
    },
}

#[derive(Subcommand)]
pub enum Issue {
    /// Print only the issue title. Requires Proxy only for OWNER/REPO on this device.
    Get {
        #[arg(value_name = "OWNER/REPO", value_parser = repository)]
        repo: String,
        number: NonZeroU64,
    },
}

fn repository(repo: &str) -> Result<String, &'static str> {
    valid_github_repository(repo)
        .then(|| repo.to_owned())
        .ok_or("expected a GitHub repository as owner/repo")
}

fn operation(provider: Provider) -> Result<BrokerRequest, (i32, &'static str)> {
    let invalid = (
        125,
        "expected HOST GET /exact/path without a query, headers or overrides",
    );
    let request = match provider {
        Provider::Cloudflare(Cloudflare::Verify) => BrokerRequest::Preset(Preset::CloudflareVerify),
        Provider::Cloudflare(Cloudflare::Zones(Zones::List)) => BrokerRequest::Preset(Preset::CloudflareZones),
        Provider::Github(Github::Repo(Repo::Get { repo })) => BrokerRequest::Preset(Preset::GithubRepo(repo)),
        Provider::Github(Github::Issue(Issue::Get { repo, number })) => BrokerRequest::Github {
            repo,
            issue: number.get(),
        },
        Provider::Endpoint(args) => {
            let [host, method, path] = args.as_slice() else {
                return Err(invalid);
            };
            if method != "GET" {
                return Err(invalid);
            }
            BrokerRequest::Get {
                host: host.clone(),
                path: path.clone(),
            }
        }
    };
    request.valid().then_some(request).ok_or(invalid)
}

pub fn execute(provider: Provider) -> Result<String, (i32, &'static str)> {
    send(&operation(provider)?)
}

pub fn capabilities(json: bool) -> Result<String, (i32, &'static str)> {
    let reply = send(&BrokerRequest::Capabilities)?;
    let commands: Vec<String> = serde_json::from_str(&reply).map_err(|_| (125, "invalid broker response"))?;
    Ok(if json {
        reply
    } else if commands.is_empty() {
        "No proxy actions configured.".into()
    } else {
        commands.join("\n")
    })
}

type Response = Result<String, (i32, &'static str)>;

pub fn send(op: &BrokerRequest) -> Response {
    Connection::open()?.request(op)
}

pub fn session(duration: &str, provider: Provider) -> Result<(), (i32, &'static str)> {
    let start = BrokerRequest::Session {
        minutes: match duration {
            "15m" => 15,
            "1h" => 60,
            _ => return Err((125, "expected 15m or 1h")),
        },
        operation: Box::new(operation(provider)?),
    };
    let connection = Connection::open()?;
    session_io(
        |op| connection.request(op),
        &start,
        std::io::stdin().lock(),
        std::io::stdout().lock(),
    )
}

fn session_io(
    send: impl Fn(&BrokerRequest) -> Response,
    start: &BrokerRequest,
    mut input: impl std::io::BufRead,
    mut output: impl std::io::Write,
) -> Result<(), (i32, &'static str)> {
    use std::io::{BufRead, Read};
    let mut op = start;
    let closed = (125, "session stream closed");
    loop {
        let reply = send(op)?;
        writeln!(output, "{reply}")
            .and_then(|_| output.flush())
            .map_err(|_| closed)?;
        let mut line = Vec::new();
        (&mut input).take(4).read_until(b'\n', &mut line).map_err(|_| closed)?;
        match line.as_slice() {
            b"" => return Ok(()),
            b"run\n" => op = &BrokerRequest::Repeat,
            _ => return Err((125, "expected run followed by a newline, or EOF")),
        }
    }
}

struct Connection(#[cfg(target_os = "macos")] *mut std::ffi::c_void);

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn riegel_connect() -> *mut std::ffi::c_void;
    fn riegel_disconnect(handle: *mut std::ffi::c_void);
    fn riegel_request(
        handle: *mut std::ffi::c_void,
        operation: *const std::ffi::c_char,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
}

#[cfg(target_os = "macos")]
impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: open owns exactly one retained connection.
        unsafe { riegel_disconnect(self.0) };
    }
}

impl Connection {
    fn open() -> Result<Self, (i32, &'static str)> {
        if std::env::var_os("RIEGEL_VAULT").is_some() || std::env::var_os("RIEGEL_CONFIG_DIR").is_some() {
            return Err((
                125,
                "the broker uses the Mac app's active vault. Remove RIEGEL_VAULT and RIEGEL_CONFIG_DIR",
            ));
        }
        #[cfg(target_os = "macos")]
        {
            // SAFETY: no arguments. A successful call transfers one retained reference.
            let handle = unsafe { riegel_connect() };
            if !handle.is_null() {
                return Ok(Self(handle));
            }
        }
        Err((
            125,
            "no verified Riegel broker. Run the CLI inside the signed Riegel.app",
        ))
    }

    #[cfg(not(target_os = "macos"))]
    fn request(&self, _: &BrokerRequest) -> Response {
        unreachable!("open requires macOS")
    }

    #[cfg(target_os = "macos")]
    fn request(&self, op: &BrokerRequest) -> Response {
        use std::ffi::CString;
        let message = CString::new(serde_json::to_vec(op).expect("serializable request")).expect("JSON has no NUL");
        let mut out = vec![0; 65536];
        // SAFETY: the synchronous client copies at most capacity bytes and does not retain pointers.
        let code = unsafe { riegel_request(self.0, message.as_ptr(), out.as_mut_ptr(), out.len()) };
        let unavailable = (
            125,
            "no verified Riegel broker. Run the CLI inside the signed Riegel.app",
        );
        match code {
            0 => {
                let end = out.iter().position(|b| *b == 0).ok_or(unavailable)?;
                let result = std::str::from_utf8(&out[..end]).map_err(|_| unavailable)?;
                if result.is_empty() || result.chars().any(char::is_control) {
                    return Err(unavailable);
                }
                Ok(result.to_owned())
            }
            1 => Err((1, "API request failed or returned an invalid response")),
            125 if matches!(op, BrokerRequest::Repeat) => Err((125, "session expired or revoked")),
            125 => Err((
                125,
                "request refused. Check the active vault, approval method and Proxy only binding",
            )),
            126 => Err((126, "not approved")),
            _ => Err(unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Cli, Cmd};
    use clap::Parser;

    use riegel_core::{BrokerRequest, Preset};

    fn parse(args: &str) -> Option<BrokerRequest> {
        let Cmd::Request(provider) =
            Cli::try_parse_from(["riegel", "request"].into_iter().chain(args.split_whitespace()))
                .ok()?
                .cmd
        else {
            return None;
        };
        super::operation(provider).ok()
    }

    #[test]
    fn sessions_allow_only_fixed_durations_and_exact_repeats() {
        for (duration, valid) in [("15m", true), ("1h", true), ("1m", false), ("forever", false)] {
            let cmd = format!("riegel session --for {duration} cloudflare verify");
            assert_eq!(Cli::try_parse_from(cmd.split_whitespace()).is_ok(), valid);
        }
        let session = |minutes, op| BrokerRequest::Session {
            minutes,
            operation: Box::new(op),
        };
        let start = session(15, Preset::CloudflareVerify.request());
        assert!(start.valid());
        assert!(session(60, Preset::CloudflareVerify.request()).valid());
        assert!(!session(61, Preset::CloudflareVerify.request()).valid());
        for op in [BrokerRequest::Capabilities, BrokerRequest::Repeat, start.clone()] {
            assert!(!session(15, op).valid());
        }
        let reply = |op: &BrokerRequest| {
            if op == &start {
                Ok("first".into())
            } else {
                assert_eq!(op, &BrokerRequest::Repeat);
                Ok("next".into())
            }
        };
        let mut output = Vec::new();
        super::session_io(reply, &start, &b"run\nrun\n"[..], &mut output).unwrap();
        assert_eq!(output, b"first\nnext\nnext\n");
        for bad in ["run", "run extra\n", "\n", "cloudflare zones list\n"] {
            output.clear();
            assert!(super::session_io(reply, &start, bad.as_bytes(), &mut output).is_err());
            assert_eq!(output, b"first\n");
        }
    }

    #[test]
    fn named_actions_only_accept_their_documented_arguments() {
        for (command, preset) in [
            ("cloudflare verify", Preset::CloudflareVerify),
            ("cloudflare zones list", Preset::CloudflareZones),
            ("github repo get acme/shop", Preset::GithubRepo("acme/shop".into())),
        ] {
            assert_eq!(parse(command), Some(BrokerRequest::Preset(preset)));
            assert!(parse(&format!("{command} --header x")).is_none());
        }
        assert!(parse("github repo get acme/shop/issues").is_none());
        assert!(parse("cloudflare zones delete").is_none());
    }

    #[test]
    fn only_exact_get_commands_are_accepted() {
        assert!(parse("api.cloudflare.com GET /client/v4/zones").is_some());
        for args in [
            "api.example.com POST /users",
            "api.example.com GET /users --header key",
            "api.example.com GET /users?a",
            "api.example.com GET //evil.org",
            "https://example.com GET /",
            "foo",
        ] {
            assert!(parse(args).is_none());
        }
    }

    #[test]
    fn only_a_fixed_issue_read_is_accepted() {
        assert!(Cli::try_parse_from("riegel request github issue get acme/shop 42".split_whitespace()).is_ok());
        for args in [
            "acme/shop 0",
            "acme/shop -1",
            "acme/shop 1/other",
            "acme/.. 1",
            "acme/. 1",
            "acme/shop?redirect 1",
            "acme/a%2Fb 1",
            "acme//other 1",
            "acme/a#x 1",
            "https://example.com 1",
            "acme/shop 42 --header Authorization",
            "acme/shop 1 -- sh",
            "a@b/shop 1",
            "acme/šhop 1",
        ] {
            let args = format!("riegel request github issue get {args}");
            assert!(Cli::try_parse_from(args.split_whitespace()).is_err(), "{args}");
        }
    }
}
