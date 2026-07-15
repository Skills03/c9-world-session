fn main() {
    if let Err(error) = command() {
        eprintln!("c9-world-session: {error}");
        std::process::exit(1);
    }
}

fn command() -> c9_world_session::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next();
    match command.as_deref() {
        Some("start") => {
            let root = arguments.next().ok_or(c9_world_session::Error::Invalid(
                "start requires ROOT ADDRESS OBJECTIVE",
            ))?;
            let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
            let objective = arguments
                .next()
                .unwrap_or_else(|| "Continue one sovereign World".into());
            c9_world_session::serve_at_with_pairing(root, &address, Some(&objective), false, true)
        }
        Some("resume") => {
            let root = arguments.next().ok_or(c9_world_session::Error::Invalid(
                "resume requires ROOT ADDRESS",
            ))?;
            let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
            let pairing = match arguments.next().as_deref() {
                None => false,
                Some("--pair") => true,
                Some(_) => {
                    return Err(c9_world_session::Error::Invalid(
                        "resume accepts only the optional --pair flag",
                    ));
                }
            };
            c9_world_session::serve_at_with_pairing(root, &address, None, false, pairing)
        }
        Some("connect") => {
            let root = arguments.next().ok_or(c9_world_session::Error::Invalid(
                "connect requires ROOT ADDRESS",
            ))?;
            let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
            let code = arguments.next();
            c9_world_session::join_at_with_code(root, &address, code.as_deref())
        }
        Some("shell" | "attach") => {
            let root = required(&mut arguments, "shell requires ROOT ADDRESS [PAIRING_CODE]")?;
            let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
            let code = arguments.next();
            c9_world_session::shell_at_with_code(root, &address, code.as_deref())
        }
        Some("status") => {
            let root = arguments
                .next()
                .ok_or(c9_world_session::Error::Invalid("status requires ROOT"))?;
            if arguments.next().as_deref() == Some("--ids") {
                c9_world_session::status_ids_at(root)
            } else {
                c9_world_session::status_at(root)
            }
        }
        Some("why") => c9_world_session::why_at(
            arguments
                .next()
                .ok_or(c9_world_session::Error::Invalid("why requires ROOT"))?,
        ),
        Some("run") => {
            let root = arguments.next().ok_or(c9_world_session::Error::Invalid(
                "run requires ROOT ADDRESS CPU|GPU|ALL",
            ))?;
            let address = arguments.next().unwrap_or_else(|| "127.0.0.1:9049".into());
            let backend = arguments.next().unwrap_or_else(|| "cpu".into());
            c9_world_session::compute_at(
                root,
                &address,
                &backend,
                number(arguments.next(), 262_144)?,
                number(arguments.next(), 256)?,
                number(arguments.next(), 1)?,
            )
        }
        Some("actor") => {
            let root = arguments.next().ok_or(c9_world_session::Error::Invalid(
                "actor requires ROOT ADDRESS IMAGE [ENTRYPOINT] [ARGUMENT]",
            ))?;
            let address = arguments.next().ok_or(c9_world_session::Error::Invalid(
                "actor requires ROOT ADDRESS IMAGE [ENTRYPOINT] [ARGUMENT]",
            ))?;
            let image = arguments.next().ok_or(c9_world_session::Error::Invalid(
                "actor requires ROOT ADDRESS IMAGE [ENTRYPOINT] [ARGUMENT]",
            ))?;
            c9_world_session::actor_at(
                root,
                &address,
                image,
                &arguments.next().unwrap_or_else(|| "main".into()),
                &arguments.next().unwrap_or_default(),
            )
        }
        Some("actor-new") => c9_world_session::actor_new_at(
            required(&mut arguments, "actor-new requires ROOT OUTPUT")?,
            required(&mut arguments, "actor-new requires ROOT OUTPUT")?,
        ),
        Some("put") => c9_world_session::put_at(
            required(&mut arguments, "put requires ROOT ADDRESS FILE")?,
            &required(&mut arguments, "put requires ROOT ADDRESS FILE")?,
            required(&mut arguments, "put requires ROOT ADDRESS FILE")?,
        ),
        Some("fetch") => c9_world_session::fetch_at(
            required(&mut arguments, "fetch requires ROOT ADDRESS CONTENT")?,
            &required(&mut arguments, "fetch requires ROOT ADDRESS CONTENT")?,
            &required(&mut arguments, "fetch requires ROOT ADDRESS CONTENT")?,
        ),
        Some("read") => c9_world_session::read_at(
            required(&mut arguments, "read requires ROOT CONTENT OUTPUT")?,
            &required(&mut arguments, "read requires ROOT CONTENT OUTPUT")?,
            required(&mut arguments, "read requires ROOT CONTENT OUTPUT")?,
        ),
        Some("demo") | None => run_demo(),
        Some("help" | "--help" | "-h") => {
            println!(
                "C9 - one World across your devices\n\n  start ROOT ADDRESS OBJECTIVE\n      Create a World and print a one-time pairing code.\n  connect ROOT ADDRESS PAIRING_CODE\n      Approve this device into the World.\n  shell ROOT ADDRESS [PAIRING_CODE]\n      Open the persistent C9 prompt.\n  resume ROOT ADDRESS [--pair]\n      Continue serving; --pair opens one new pairing window.\n  status ROOT [--ids]\n  why ROOT\n  put ROOT ADDRESS FILE\n  fetch ROOT ADDRESS NAME_OR_CONTENT\n  read ROOT NAME_OR_CONTENT OUTPUT\n  run ROOT ADDRESS CPU|GPU|ALL [ELEMENTS ROUNDS SEED]\n  actor-new ROOT OUTPUT\n  actor ROOT ADDRESS IMAGE [ENTRYPOINT] [ARGUMENT]\n  demo"
            );
            Ok(())
        }
        _ => Err(c9_world_session::Error::Invalid(
            "usage: c9-world-session [start|resume|connect|shell|status|why|put|fetch|read|run|actor-new|actor|demo|help] [arguments]",
        )),
    }
}

fn number(value: Option<String>, default: u32) -> c9_world_session::Result<u32> {
    value.map_or(Ok(default), |value| {
        value
            .parse()
            .map_err(|_| c9_world_session::Error::Invalid("compute arguments must be u32"))
    })
}

fn required(
    arguments: &mut impl Iterator<Item = String>,
    message: &'static str,
) -> c9_world_session::Result<String> {
    arguments
        .next()
        .ok_or(c9_world_session::Error::Invalid(message))
}

fn run_demo() -> c9_world_session::Result<()> {
    let report = c9_world_session::run()?;
    for check in &report.checks {
        println!(
            "{}: {}",
            if check.passed { "PASS" } else { "FAIL" },
            check.name
        );
        if !check.passed {
            println!("      {:?}", check.evidence);
        }
    }
    report
        .passed()
        .then_some(())
        .ok_or(c9_world_session::Error::Invalid("journey failed"))
}
