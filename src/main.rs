//! The command line of opcua-once: one operation, its result as JSON on standard output, and an exit code that says
//! what became of it.
use clap::{Args, Parser, Subcommand};
use opcua_once::{Error, Login, Op, Options, Outcome, Wait};
use serde_json::{json, Value};
use std::{path::PathBuf, process::ExitCode, time::Duration};

const EXIT: &str = "\
Exit codes:
  0  done: the result is on standard output, as JSON
  1  not done: nothing was sent, or the server turned the request down before
     acting on it; the same command may be run again
  2  unknown: a write or a call left, and no answer says what became of it;
     look before running it again

Values are JSON (42, 21.5, true, '\"auto\"', '[1, 2, 3]'); anything that is no
JSON is taken as text (auto). A value is sent as the type the node has.
Text that starts with a dash goes after `--`, or in JSON quotes ('\"-x\"').

A password is read from $OPCUA_ONCE_PASSWORD or from --password-file, never
from the command line.";

#[derive(Parser)]
#[command(name = "opcua-once", version, about = "One OPC UA operation: read, write, wait or call. JSON out, secure by default.", after_help = EXIT)]
struct Cli {
    #[command(flatten)]
    link: Link,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Link {
    /// strongest (the strongest the server offers), aes256sha256rsapss, basic256sha256, aes128sha256rsaoaep, or none
    #[arg(long, global = true, default_value = "strongest", value_name = "POLICY")]
    security: String,
    /// signandencrypt (the default) or sign
    #[arg(long, global = true, value_name = "MODE")]
    mode: Option<String>,
    /// Log in with this user name; the password comes from $OPCUA_ONCE_PASSWORD or --password-file
    #[arg(long, global = true, value_name = "NAME")]
    user: Option<String>,
    /// A file whose first line is the password
    #[arg(long, global = true, value_name = "FILE")]
    password_file: Option<PathBuf>,
    /// The PKI directory: own certificate and key, trusted and rejected server certificates
    #[arg(long, global = true, env = "OPCUA_ONCE_PKI", value_name = "DIR")]
    pki: Option<PathBuf>,
    /// Seconds one exchange with the server may take
    #[arg(long, global = true, default_value_t = 10.0, value_name = "SECONDS")]
    timeout: f64,
}

#[derive(Subcommand)]
enum Command {
    /// Print a node's value
    Read {
        /// opc.tcp://host[:4840][/path]
        url: String,
        /// The node, e.g. 'ns=2;s=Line1.Speed' or 'ns=3;i=1042'
        node: String,
    },
    /// Write a value to a node, as the type the node has
    Write {
        url: String,
        node: String,
        /// JSON, or text
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Read a node again and again until it fulfils a condition, and print the value that did
    Wait {
        url: String,
        node: String,
        /// A value (true, 5, auto) or operators: '{"min": 30}', '{"above": 5, "below": 9}', '{"equals": "auto"}'
        #[arg(long, value_name = "CONDITION", allow_negative_numbers = true)]
        until: String,
        /// Milliseconds between two reads
        #[arg(long, default_value_t = 500, value_name = "MS")]
        every: u64,
        /// Wait for the change: the condition must first not hold, then hold
        #[arg(long)]
        edge: bool,
        /// Give up after this many seconds (exit code 1)
        #[arg(long, value_name = "SECONDS")]
        within: Option<f64>,
    },
    /// Call a method and print its output
    Call {
        url: String,
        /// The object the method is called on
        object: String,
        /// The method
        method: String,
        /// The inputs, each JSON or text, each sent as the type the method declares
        #[arg(allow_negative_numbers = true)]
        inputs: Vec<String>,
    },
    /// List what is below a node (the Objects folder when no node is given)
    Browse { url: String, node: Option<String> },
    /// List the endpoints a server offers; nothing is read or written
    Endpoints { url: String },
    /// Serve one OPC UA server to an AI agent: a Model Context Protocol server on standard input and output
    ///
    /// The agent reads, browses and waits. It writes only the nodes given with --allow-write and calls only the
    /// methods given with --allow-call.
    Mcp {
        url: String,
        /// A node the agent may write; repeat it for every node
        #[arg(long, value_name = "NODE")]
        allow_write: Vec<String>,
        /// A method the agent may call; repeat it for every method
        #[arg(long, value_name = "METHOD")]
        allow_call: Vec<String>,
    },
    /// Show this client's certificate (made when there is none), or make a new one with `renew`
    Cert {
        #[arg(value_parser = ["renew"])]
        action: Option<String>,
    },
    /// Trust the server certificate with this thumbprint, after a connection to it was refused
    Trust {
        /// As the refusal printed it; compare it with the one the device shows first
        thumbprint: String,
    },
}

/// A value of the command line: JSON, or the text as it is.
fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
}

fn seconds(what: &str, s: f64) -> Result<Duration, Error> {
    Duration::try_from_secs_f64(s).map_err(|_| usage(format!("{what} {s} is no time")))
}

/// A mistake on the command line: nothing was sent.
fn usage(message: String) -> Error {
    Error::not_done(message)
}

fn password(link: &Link) -> Result<String, Error> {
    if let Some(file) = &link.password_file {
        let text = std::fs::read_to_string(file).map_err(|e| usage(format!("the password file {file:?}: {e}")))?;
        return text.lines().next().filter(|l| !l.is_empty()).map(str::to_string).ok_or_else(|| usage(format!("the password file {file:?} is empty")));
    }
    std::env::var("OPCUA_ONCE_PASSWORD").ok().filter(|p| !p.is_empty()).ok_or_else(|| usage("--user needs a password: set $OPCUA_ONCE_PASSWORD or give --password-file".into()))
}

fn options(link: &Link) -> Result<Options, Error> {
    let mut o = Options { security: link.security.parse()?, mode: link.mode.as_deref().map(str::parse).transpose()?, timeout: seconds("a timeout of", link.timeout)?, ..Options::default() };
    if let Some(pki) = &link.pki {
        o.pki = pki.clone();
    }
    match &link.user {
        Some(user) => o.login = Some(Login { user: user.clone(), password: password(link)? }),
        None if link.password_file.is_some() => return Err(usage("--password-file belongs to --user".into())),
        None => {}
    }
    Ok(o)
}

async fn run(cli: Cli) -> Result<Option<Value>, Error> {
    let o = options(&cli.link)?;
    Ok(Some(match cli.command {
        Command::Read { url, node } => opcua_once::run(&url, &node, Op::Read, &o).await?,
        Command::Write { url, node, value: v } => opcua_once::run(&url, &node, Op::Write(value(&v)), &o).await?,
        Command::Wait { url, node, until, every, edge, within } => {
            let wait = Wait { until: value(&until), every: Duration::from_millis(every), edge, within: within.map(|s| seconds("--within", s)).transpose()? };
            opcua_once::run(&url, &node, Op::Wait(wait), &o).await?
        }
        Command::Call { url, object, method, inputs } => opcua_once::run(&url, &method, Op::Call { object, inputs: inputs.iter().map(|i| value(i)).collect() }, &o).await?,
        Command::Browse { url, node } => opcua_once::browse(&url, node.as_deref().unwrap_or(opcua_once::OBJECTS), &o).await?,
        Command::Mcp { url, allow_write, allow_call } => {
            let mut server = opcua_once::mcp::Server::new(&url, o)?;
            for node in &allow_write {
                server = server.allow_write(node)?;
            }
            for method in &allow_call {
                server = server.allow_call(method)?;
            }
            let may = |what: &str, list: &[String]| if list.is_empty() { format!("{what} nothing") } else { format!("{what} {}", list.join(", ")) };
            eprintln!("opcua-once: serving {url} to an agent on standard input and output; it may read, {} and {}", may("write", &allow_write), may("call", &allow_call));
            server.serve(tokio::io::BufReader::new(tokio::io::stdin()), tokio::io::stdout()).await.map_err(|e| Error::not_done(format!("standard input: {e}")))?;
            return Ok(None);
        }
        Command::Endpoints { url } => {
            Value::Array(opcua_once::endpoints(&url, &o).await?.into_iter().map(|e| json!({ "security": e.security, "mode": e.mode, "url": e.url, "users": e.users, "taken_by_default": e.taken_by_default })).collect())
        }
        Command::Cert { action } => {
            let (cert, made) = opcua_once::certificate(&o.pki, action.is_some())?;
            let what = if made { "made the client's certificate in" } else { "the client's certificate in" };
            println!("{what} {:?}\n{}", o.pki, opcua_once::about(&cert));
            return Ok(None);
        }
        Command::Trust { thumbprint } => {
            println!("trusted: {:?}", opcua_once::trust(&o.pki, &thumbprint)?);
            return Ok(None);
        }
    }))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::try_parse().unwrap_or_else(|e| {
        // a mistake on the command line is "not done" (1), not clap's 2, which here means "unknown"
        let _ = e.print();
        std::process::exit(if e.use_stderr() { 1 } else { 0 })
    });
    match run(cli).await {
        Ok(Some(value)) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("opcua-once: {e}");
            match e.outcome() {
                Outcome::NotDone => ExitCode::from(1),
                Outcome::Unknown => {
                    eprintln!("opcua-once: unknown whether it happened: the request left, and no answer says what became of it. Look before sending it again.");
                    ExitCode::from(2)
                }
            }
        }
    }
}
