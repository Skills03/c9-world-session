use std::path::PathBuf;

use c9_world_session::{Error, Result};

fn main() {
    if let Err(error) = command() {
        eprintln!("c9: {error}");
        std::process::exit(1);
    }
}

fn command() -> Result<()> {
    let mut values = std::env::args().skip(1).collect::<Vec<_>>();
    let root = profile(&mut values)?;
    let mut arguments = values.into_iter();
    match arguments.next().as_deref() {
        Some("host") => {
            let mut rest = arguments.collect::<Vec<_>>();
            if rest.first().is_some_and(|value| value == "stop") {
                return Err(Error::Invalid("host is foreground; stop it with Ctrl+C"));
            }
            let address = if rest.first().is_some_and(|value| value.contains(':')) {
                rest.remove(0)
            } else {
                "0.0.0.0:9049".into()
            };
            let objective = if rest.is_empty() {
                "My sovereign computer".into()
            } else {
                rest.join(" ")
            };
            c9_world_session::host_at(root, &address, &objective)
        }
        Some("join") => {
            let invitation = required(&mut arguments, "join requires a c9:// invite")?;
            let no_shell = match (arguments.next().as_deref(), arguments.next()) {
                (None, None) => false,
                (Some("--no-shell"), None) => true,
                _ => return Err(Error::Invalid("join accepts only --no-shell")),
            };
            let address = c9_world_session::join_at_with_invite(&root, &invitation)?;
            if no_shell {
                Ok(())
            } else {
                c9_world_session::shell_attached_at(root, &address)
            }
        }
        Some("shell" | "attach") => {
            let rest = arguments.collect::<Vec<_>>();
            if rest.is_empty() {
                let address = c9_world_session::endpoint_at(&root)?;
                c9_world_session::shell_at_with_code(root, &address, None)
            } else {
                let mut rest = rest.into_iter();
                let legacy_root = required(&mut rest, "shell requires ROOT ADDRESS [CODE]")?;
                let address = required(&mut rest, "shell requires ROOT ADDRESS [CODE]")?;
                let code = rest.next();
                c9_world_session::shell_at_with_code(legacy_root, &address, code.as_deref())
            }
        }
        Some("run") => run_command(root, arguments.collect()),
        Some("publish") => {
            let port = required(&mut arguments, "publish requires PORT [--for DURATION]")?
                .parse()
                .map_err(|_| Error::Invalid("publish PORT must be 1..65535"))?;
            let rest = arguments.collect::<Vec<_>>();
            let seconds = match rest.as_slice() {
                [] => 3_600,
                [flag, value] if flag == "--for" => duration(value)?,
                _ => return Err(Error::Invalid("publish accepts only --for DURATION")),
            };
            c9_world_session::publish_lan_at(port, seconds)
        }
        Some("status" | "online") => {
            let rest = arguments.collect::<Vec<_>>();
            match rest.as_slice() {
                [] => c9_world_session::status_at(root),
                [flag] if flag == "--ids" => c9_world_session::status_ids_at(root),
                [legacy_root] => c9_world_session::status_at(legacy_root),
                [legacy_root, flag] if flag == "--ids" => {
                    c9_world_session::status_ids_at(legacy_root)
                }
                _ => Err(Error::Invalid("status accepts [--ids]")),
            }
        }
        Some("why") => c9_world_session::why_at(arguments.next().unwrap_or_else(|| path(root))),
        Some("access") => c9_world_session::access_at(root),
        Some("history") => c9_world_session::history_at(root),
        Some("leave") => c9_world_session::leave_at(root),
        Some("stop") => Err(Error::Invalid(
            "hosts and publications run in the foreground; stop them with Ctrl+C",
        )),
        Some("put" | "transfer") => storage_put(root, arguments.collect()),
        Some("fetch") => storage_fetch(root, arguments.collect()),
        Some("read") => storage_read(root, arguments.collect()),
        Some("new") => {
            c9_world_session::actor_new_at(root, required(&mut arguments, "new requires OUTPUT")?)
        }
        Some("start") => {
            let legacy_root = required(&mut arguments, "start requires ROOT ADDRESS OBJECTIVE")?;
            let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
            let objective = arguments
                .next()
                .unwrap_or_else(|| "Continue one sovereign World".into());
            c9_world_session::serve_at_with_pairing(
                legacy_root,
                &address,
                Some(&objective),
                false,
                true,
            )
        }
        Some("resume") => legacy_resume(arguments),
        Some("connect") => legacy_connect(arguments),
        Some("actor") => legacy_actor(arguments),
        Some("actor-new") => c9_world_session::actor_new_at(
            required(&mut arguments, "actor-new requires ROOT OUTPUT")?,
            required(&mut arguments, "actor-new requires ROOT OUTPUT")?,
        ),
        Some("demo") | None => run_demo(),
        Some("help" | "--help" | "-h") => {
            help();
            Ok(())
        }
        _ => Err(Error::Invalid("unknown command; use `c9 help`")),
    }
}

fn run_command(root: PathBuf, values: Vec<String>) -> Result<()> {
    if values.len() >= 3 && matches!(values[2].as_str(), "cpu" | "gpu" | "all") {
        return c9_world_session::compute_at(
            &values[0],
            &values[1],
            &values[2],
            number(values.get(3), 262_144)?,
            number(values.get(4), 256)?,
            number(values.get(5), 1)?,
        );
    }
    let address = c9_world_session::endpoint_at(&root)?;
    let Some(first) = values.first() else {
        return Err(Error::Invalid("run requires --cpu, --gpu, --all, or IMAGE"));
    };
    if let Some(backend) = first.strip_prefix("--")
        && matches!(backend, "cpu" | "gpu" | "all")
    {
        return c9_world_session::compute_at(
            root,
            &address,
            backend,
            number(values.get(1), 262_144)?,
            number(values.get(2), 256)?,
            number(values.get(3), 1)?,
        );
    }
    c9_world_session::actor_at(
        root,
        &address,
        first,
        "main",
        values.get(1).map_or("", String::as_str),
    )
}

fn storage_put(root: PathBuf, values: Vec<String>) -> Result<()> {
    if values.len() == 3 {
        c9_world_session::put_at(&values[0], &values[1], &values[2])
    } else if values.len() == 1 {
        let address = c9_world_session::endpoint_at(&root)?;
        c9_world_session::put_at(root, &address, &values[0])
    } else {
        Err(Error::Invalid("put requires FILE"))
    }
}

fn storage_fetch(root: PathBuf, values: Vec<String>) -> Result<()> {
    if values.len() == 3 {
        c9_world_session::fetch_at(&values[0], &values[1], &values[2])
    } else if values.len() == 1 {
        let address = c9_world_session::endpoint_at(&root)?;
        c9_world_session::fetch_at(root, &address, &values[0])
    } else {
        Err(Error::Invalid("fetch requires NAME_OR_CONTENT"))
    }
}

fn storage_read(root: PathBuf, values: Vec<String>) -> Result<()> {
    match values.as_slice() {
        [name, output] => c9_world_session::read_at(root, name, output),
        [legacy_root, name, output] => c9_world_session::read_at(legacy_root, name, output),
        _ => Err(Error::Invalid("read requires NAME_OR_CONTENT OUTPUT")),
    }
}

fn legacy_resume(mut arguments: impl Iterator<Item = String>) -> Result<()> {
    let root = required(&mut arguments, "resume requires ROOT ADDRESS")?;
    let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
    let pairing = match arguments.next().as_deref() {
        None => false,
        Some("--pair") => true,
        Some(_) => return Err(Error::Invalid("resume accepts only --pair")),
    };
    c9_world_session::serve_at_with_pairing(root, &address, None, false, pairing)
}

fn legacy_connect(mut arguments: impl Iterator<Item = String>) -> Result<()> {
    let root = required(&mut arguments, "connect requires ROOT ADDRESS")?;
    let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
    let code = arguments.next();
    c9_world_session::join_at_with_code(root, &address, code.as_deref())
}

fn legacy_actor(mut arguments: impl Iterator<Item = String>) -> Result<()> {
    let message = "actor requires ROOT ADDRESS IMAGE [ENTRYPOINT] [ARGUMENT]";
    let root = required(&mut arguments, message)?;
    let address = required(&mut arguments, message)?;
    let image = required(&mut arguments, message)?;
    c9_world_session::actor_at(
        root,
        &address,
        image,
        &arguments.next().unwrap_or_else(|| "main".into()),
        &arguments.next().unwrap_or_default(),
    )
}

fn profile(values: &mut Vec<String>) -> Result<PathBuf> {
    if values.first().is_some_and(|value| value == "--root") {
        if values.len() < 2 {
            return Err(Error::Invalid("--root requires PATH"));
        }
        values.remove(0);
        return Ok(values.remove(0).into());
    }
    if let Some(root) = std::env::var_os("C9_HOME") {
        return Ok(root.into());
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".c9"))
        .ok_or(Error::Invalid("set C9_HOME or HOME"))
}

fn duration(value: &str) -> Result<u64> {
    let (number, multiplier) = match value.as_bytes().last() {
        Some(b's') => (&value[..value.len() - 1], 1),
        Some(b'm') => (&value[..value.len() - 1], 60),
        Some(b'h') => (&value[..value.len() - 1], 3_600),
        _ => (value, 1),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(multiplier))
        .filter(|seconds| (1..=86_400).contains(seconds))
        .ok_or(Error::Invalid("duration must be 1s..24h, for example 10m"))
}

fn number(value: Option<&String>, default: u32) -> Result<u32> {
    value.map_or(Ok(default), |value| {
        value
            .parse()
            .map_err(|_| Error::Invalid("compute arguments must be u32"))
    })
}

fn required(arguments: &mut impl Iterator<Item = String>, message: &'static str) -> Result<String> {
    arguments.next().ok_or(Error::Invalid(message))
}

fn path(path: PathBuf) -> String {
    path.to_string_lossy().into_owned()
}

fn help() {
    println!(
        "C9 - one sovereign computer across explicitly contributed devices\n\n  c9 host [ADDRESS] [OBJECTIVE]\n  c9 join INVITE [--no-shell]\n  c9 shell\n  c9 run --cpu|--gpu|--all [ELEMENTS ROUNDS SEED]\n  c9 run IMAGE [ARGUMENT]\n  c9 publish PORT [--for 10m]     LAN-only foreground proxy\n  c9 put FILE | fetch NAME | read NAME OUTPUT\n  c9 status | why | access | history\n  c9 leave                        detach; does not fake revocation\n\nGlobal option: --root PATH. Environment: C9_HOME, C9_ADVERTISE.\n`c9 join` opens the capability shell. It is not an ambient host shell."
    );
}

fn run_demo() -> Result<()> {
    let report = c9_world_session::run()?;
    for check in &report.checks {
        println!(
            "{}: {}",
            if check.passed { "PASS" } else { "FAIL" },
            check.name
        );
    }
    report
        .passed()
        .then_some(())
        .ok_or(Error::Invalid("journey failed"))
}
