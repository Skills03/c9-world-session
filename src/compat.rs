//! Explicit owner-contributed host compatibility workspace.
//!
//! File operations are confined to `ROOT/workspace`. Command execution is not
//! C9 Actor isolation: it runs with the authority of the host process and must
//! only be exposed through an explicit owner-granted compatibility Handle.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const WORKSPACE: &str = "workspace";
static TEMPORARY: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub(crate) struct CompatLimits {
    pub max_command_bytes: usize,
    pub max_output_bytes: usize,
    pub max_write_bytes: usize,
    pub max_files: usize,
    pub timeout: Duration,
}

impl Default for CompatLimits {
    fn default() -> Self {
        Self {
            max_command_bytes: 16 * 1024,
            max_output_bytes: 1024 * 1024,
            max_write_bytes: 4 * 1024 * 1024,
            max_files: 10_000,
            timeout: Duration::from_secs(5 * 60),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorkspaceFile {
    /// Normalized path relative to `ROOT/workspace`.
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompatOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub output_limit_exceeded: bool,
    /// Persistent working directory relative to `ROOT/workspace`.
    pub cwd: PathBuf,
}

pub(crate) struct CompatWorkspace {
    root: PathBuf,
    cwd: PathBuf,
    limits: CompatLimits,
}

impl CompatWorkspace {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_limits(root, CompatLimits::default())
    }

    pub fn open_with_limits(root: impl AsRef<Path>, limits: CompatLimits) -> io::Result<Self> {
        validate_limits(&limits)?;
        fs::create_dir_all(root.as_ref())?;
        let workspace = root.as_ref().join(WORKSPACE);
        match fs::symlink_metadata(&workspace) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(invalid("workspace must be a real directory"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                create_directory(&workspace)?;
            }
            Err(error) => return Err(error),
        }
        Ok(Self {
            root: fs::canonicalize(workspace)?,
            cwd: PathBuf::new(),
            limits,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn change_dir(&mut self, path: impl AsRef<Path>) -> io::Result<()> {
        let relative = normalize(&self.cwd, path.as_ref())?;
        ensure_real_directory(&self.root, &relative)?;
        self.cwd = relative;
        Ok(())
    }

    pub fn validate_run(&self, command: &str) -> io::Result<()> {
        if command.len() > self.limits.max_command_bytes || command.contains('\0') {
            return Err(invalid("compatibility command is invalid or too large"));
        }
        if let Some(target) = standalone_cd(command)? {
            if let Some(path) = target {
                let relative = normalize(&self.cwd, &path)?;
                ensure_real_directory(&self.root, &relative)?;
            }
            return Ok(());
        }
        ensure_real_directory(&self.root, &self.cwd)
    }

    pub fn validate_create_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let relative = normalize(&self.cwd, path.as_ref())?;
        validate_existing_path(&self.root, &relative, true)
    }

    pub fn validate_write(&self, path: impl AsRef<Path>, bytes: usize) -> io::Result<()> {
        if bytes > self.limits.max_write_bytes {
            return Err(invalid("compatibility write limit exceeded"));
        }
        let relative = normalize(&self.cwd, path.as_ref())?;
        if relative.as_os_str().is_empty() {
            return Err(invalid("file path is empty"));
        }
        validate_existing_path(&self.root, &relative, false)
    }

    pub fn create_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let relative = normalize(&self.cwd, path.as_ref())?;
        if relative.as_os_str().is_empty() {
            return Ok(());
        }
        ensure_directories(&self.root, &relative).map(|_| ())
    }

    /// Enumerate regular files deterministically. Directory symlinks and file
    /// symlinks are ignored rather than followed.
    pub fn files(&self) -> io::Result<Vec<WorkspaceFile>> {
        let mut found = Vec::new();
        let mut pending = vec![(self.root.clone(), PathBuf::new())];
        while let Some((directory, relative)) = pending.pop() {
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                let path = relative.join(entry.file_name());
                if kind.is_dir() {
                    pending.push((entry.path(), path));
                } else if kind.is_file() {
                    if found.len() >= self.limits.max_files {
                        return Err(invalid("workspace file limit exceeded"));
                    }
                    found.push(WorkspaceFile {
                        path,
                        bytes: entry.metadata()?.len(),
                    });
                }
            }
        }
        found.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(found)
    }

    /// Atomically replace one bounded regular file. Existing symlinks and
    /// symlinked parent components are rejected.
    pub fn write(&self, path: impl AsRef<Path>, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > self.limits.max_write_bytes {
            return Err(invalid("compatibility write limit exceeded"));
        }
        let relative = normalize(&self.cwd, path.as_ref())?;
        if relative.as_os_str().is_empty() {
            return Err(invalid("file path is empty"));
        }
        let parent = relative.parent().unwrap_or_else(|| Path::new(""));
        let directory = ensure_directories(&self.root, parent)?;
        let destination = self.root.join(&relative);
        if let Ok(metadata) = fs::symlink_metadata(&destination)
            && (metadata.file_type().is_symlink() || !metadata.is_file())
        {
            return Err(invalid("destination must be a real regular file"));
        }

        let mut temporary = None;
        for _ in 0..32 {
            let mut name = OsString::from(".c9-write-");
            name.push(std::process::id().to_string());
            name.push("-");
            name.push(TEMPORARY.fetch_add(1, Ordering::Relaxed).to_string());
            let candidate = directory.join(name);
            match private_new_file(&candidate) {
                Ok(file) => {
                    temporary = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        let (temporary, mut file) =
            temporary.ok_or_else(|| invalid("cannot allocate temp file"))?;
        let committed = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &destination)?;
            sync_directory(&directory)
        })();
        if committed.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        committed
    }

    /// Run one host command from the persistent workspace cwd. A standalone
    /// `cd [PATH]` is handled internally so cwd persists across invocations.
    pub fn run(&mut self, command: &str) -> io::Result<CompatOutput> {
        self.validate_run(command)?;
        if let Some(target) = standalone_cd(command)? {
            match target {
                Some(path) => self.change_dir(path)?,
                None => self.cwd.clear(),
            }
            return Ok(self.output(Some(0), Vec::new(), Vec::new(), false, false));
        }

        ensure_real_directory(&self.root, &self.cwd)?;
        let mut process = platform_command(command);
        process
            .current_dir(self.root.join(&self.cwd))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_process_group(&mut process);
        let mut child = process.spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("command stdout unavailable"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("command stderr unavailable"))?;
        let used = Arc::new(AtomicUsize::new(0));
        let exceeded = Arc::new(AtomicBool::new(false));
        let out_reader = capture(stdout, self.limits.max_output_bytes, &used, &exceeded);
        let err_reader = capture(stderr, self.limits.max_output_bytes, &used, &exceeded);

        let started = Instant::now();
        let mut timed_out = false;
        let status = loop {
            if exceeded.load(Ordering::Relaxed) {
                terminate_tree(&mut child);
                break child.wait()?;
            }
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if started.elapsed() >= self.limits.timeout {
                timed_out = true;
                terminate_tree(&mut child);
                break child.wait()?;
            }
            thread::sleep(Duration::from_millis(10));
        };
        let stdout = join_reader(out_reader)?;
        let stderr = join_reader(err_reader)?;
        Ok(self.output(
            status.code(),
            stdout,
            stderr,
            timed_out,
            exceeded.load(Ordering::Relaxed),
        ))
    }

    fn output(
        &self,
        exit_code: Option<i32>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        timed_out: bool,
        output_limit_exceeded: bool,
    ) -> CompatOutput {
        CompatOutput {
            exit_code,
            stdout,
            stderr,
            timed_out,
            output_limit_exceeded,
            cwd: self.cwd.clone(),
        }
    }
}

fn validate_limits(limits: &CompatLimits) -> io::Result<()> {
    if limits.max_command_bytes == 0
        || limits.max_command_bytes > 1024 * 1024
        || limits.max_output_bytes == 0
        || limits.max_output_bytes > 64 * 1024 * 1024
        || limits.max_write_bytes == 0
        || limits.max_write_bytes > 1024 * 1024 * 1024
        || limits.max_files == 0
        || limits.max_files > 1_000_000
        || limits.timeout.is_zero()
        || limits.timeout > Duration::from_secs(24 * 60 * 60)
    {
        return Err(invalid("invalid compatibility limits"));
    }
    Ok(())
}

fn normalize(base: &Path, path: &Path) -> io::Result<PathBuf> {
    let mut normalized = base
        .components()
        .fold(PathBuf::new(), |mut value, component| {
            value.push(component.as_os_str());
            value
        });
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(value) => normalized.push(value),
            Component::ParentDir if normalized.pop() => {}
            Component::ParentDir => return Err(invalid("path escapes compatibility workspace")),
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid("compatibility path must be relative"));
            }
        }
    }
    Ok(normalized)
}

fn ensure_real_directory(root: &Path, relative: &Path) -> io::Result<()> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(invalid("workspace path crosses a non-directory or symlink"));
        }
    }
    Ok(())
}

fn ensure_directories(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(invalid(
                    "workspace parent crosses a non-directory or symlink",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => create_directory(&current)?,
            Err(error) => return Err(error),
        }
    }
    Ok(current)
}

fn validate_existing_path(root: &Path, relative: &Path, directory: bool) -> io::Result<()> {
    let mut current = root.to_path_buf();
    let components = relative.components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        let final_component = index + 1 == components.len();
        match fs::symlink_metadata(&current) {
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || (final_component && !directory && !metadata.is_file())
                    || ((!final_component || directory) && !metadata.is_dir()) =>
            {
                return Err(invalid(
                    "workspace path crosses an incompatible file or symlink",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn standalone_cd(command: &str) -> io::Result<Option<Option<PathBuf>>> {
    let trimmed = command.trim();
    if trimmed.is_empty() || !trimmed.starts_with("cd") {
        return Ok(None);
    }
    let suffix = &trimmed[2..];
    if !suffix.is_empty() && !suffix.starts_with(char::is_whitespace) {
        return Ok(None);
    }
    if suffix.contains(['\r', '\n']) {
        return Err(invalid("persistent cd must be a standalone command"));
    }
    let words = quoted_words(trimmed)?;
    if words.first().map(String::as_str) != Some("cd") {
        return Ok(None);
    }
    match words.as_slice() {
        [_] => Ok(Some(None)),
        [_, target] => Ok(Some(Some(PathBuf::from(target)))),
        _ => Err(invalid("persistent cd accepts one path")),
    }
}

fn quoted_words(input: &str) -> io::Result<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for character in input.chars() {
        match (quote, character) {
            (Some(open), close) if open == close => quote = None,
            (Some(_), value) => word.push(value),
            (None, '\'' | '"') => quote = Some(character),
            (None, value) if value.is_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            (None, ';' | '|' | '&' | '<' | '>') => {
                return Err(invalid("persistent cd must be a standalone command"));
            }
            (None, value) => word.push(value),
        }
    }
    if quote.is_some() {
        return Err(invalid("unterminated quote in persistent cd"));
    }
    if !word.is_empty() {
        words.push(word);
    }
    Ok(words)
}

fn capture<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
    used: &Arc<AtomicUsize>,
    exceeded: &Arc<AtomicBool>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    let used = Arc::clone(used);
    let exceeded = Arc::clone(exceeded);
    thread::spawn(move || {
        let mut captured = Vec::new();
        let mut block = [0_u8; 8192];
        loop {
            let read = reader.read(&mut block)?;
            if read == 0 {
                break;
            }
            let keep = reserve(&used, limit, read);
            captured.extend_from_slice(&block[..keep]);
            if keep != read {
                exceeded.store(true, Ordering::Relaxed);
            }
        }
        Ok(captured)
    })
}

fn reserve(used: &AtomicUsize, limit: usize, requested: usize) -> usize {
    let mut current = used.load(Ordering::Relaxed);
    loop {
        let keep = requested.min(limit.saturating_sub(current));
        match used.compare_exchange_weak(
            current,
            current + keep,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return keep,
            Err(next) => current = next,
        }
    }
}

fn join_reader(reader: thread::JoinHandle<io::Result<Vec<u8>>>) -> io::Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| io::Error::other("compatibility output reader panicked"))?
}

#[cfg(unix)]
fn platform_command(command: &str) -> Command {
    let mut process = Command::new("/bin/sh");
    process.args(["-lc", command]);
    process
}

#[cfg(windows)]
fn platform_command(command: &str) -> Command {
    let mut process = Command::new("powershell.exe");
    process.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        command,
    ]);
    process
}

#[cfg(unix)]
fn configure_process_group(process: &mut Command) {
    use std::os::unix::process::CommandExt;
    process.process_group(0);
}

#[cfg(windows)]
fn configure_process_group(_process: &mut Command) {}

fn terminate_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

fn private_new_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn create_directory(path: &Path) -> io::Result<()> {
    fs::create_dir(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST: AtomicU64 = AtomicU64::new(1);

    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "c9-compat-{}-{}",
            std::process::id(),
            TEST.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn limits() -> CompatLimits {
        CompatLimits {
            max_command_bytes: 1024,
            max_output_bytes: 1024,
            max_write_bytes: 128,
            max_files: 16,
            timeout: Duration::from_secs(2),
        }
    }

    #[test]
    fn paths_files_and_atomic_writes_remain_in_workspace() {
        let profile = root();
        drop(CompatWorkspace::open(&profile).unwrap());
        let mut workspace = CompatWorkspace::open_with_limits(&profile, limits()).unwrap();
        workspace.write("nested/note.txt", b"one").unwrap();
        workspace.write("nested/note.txt", b"two").unwrap();
        workspace.run("cd nested").unwrap();
        workspace.write("second.txt", b"second").unwrap();
        assert_eq!(workspace.cwd, Path::new("nested"));
        assert_eq!(
            fs::read(workspace.root().join("nested/note.txt")).unwrap(),
            b"two"
        );
        assert_eq!(
            workspace.files().unwrap(),
            vec![
                WorkspaceFile {
                    path: "nested/note.txt".into(),
                    bytes: 3
                },
                WorkspaceFile {
                    path: "nested/second.txt".into(),
                    bytes: 6
                },
            ]
        );
        workspace.run("cd ..").unwrap();
        assert!(workspace.run("cd ..").is_err());
        assert!(workspace.write("../escape", b"no").is_err());
        assert!(workspace.write("large", &[0; 129]).is_err());
        fs::remove_dir_all(profile).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_and_writes_never_follow_symlinks() {
        use std::os::unix::fs::symlink;

        let profile = root();
        let outside = root();
        fs::write(outside.join("secret"), b"secret").unwrap();
        let workspace = CompatWorkspace::open_with_limits(&profile, limits()).unwrap();
        symlink(&outside, workspace.root().join("link")).unwrap();
        assert!(workspace.files().unwrap().is_empty());
        assert!(workspace.write("link/changed", b"no").is_err());
        fs::remove_dir_all(profile).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn command_returns_bounded_output_and_persists_cwd() {
        let profile = root();
        let mut workspace = CompatWorkspace::open_with_limits(&profile, limits()).unwrap();
        workspace.write("nested/file", b"x").unwrap();
        workspace.run("cd \"nested\"").unwrap();

        #[cfg(unix)]
        let command = "printf out; printf err >&2; exit 7";
        #[cfg(windows)]
        let command = "[Console]::Out.Write('out'); [Console]::Error.Write('err'); exit 7";
        let output = workspace.run(command).unwrap();
        assert_eq!(output.exit_code, Some(7));
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
        assert_eq!(output.cwd, Path::new("nested"));
        assert!(!output.timed_out && !output.output_limit_exceeded);
        fs::remove_dir_all(profile).unwrap();
    }

    #[test]
    fn output_and_time_are_hard_bounded() {
        let profile = root();
        let mut small = limits();
        small.max_output_bytes = 8;
        small.timeout = Duration::from_millis(100);
        let mut workspace = CompatWorkspace::open_with_limits(&profile, small).unwrap();

        #[cfg(unix)]
        let output_command = "printf 0123456789abcdef";
        #[cfg(windows)]
        let output_command = "[Console]::Out.Write('0123456789abcdef')";
        let output = workspace.run(output_command).unwrap();
        assert!(output.output_limit_exceeded);
        assert!(output.stdout.len() + output.stderr.len() <= 8);

        #[cfg(unix)]
        let slow_command = "sleep 2";
        #[cfg(windows)]
        let slow_command = "Start-Sleep -Seconds 2";
        let output = workspace.run(slow_command).unwrap();
        assert!(output.timed_out);
        fs::remove_dir_all(profile).unwrap();
    }
}
