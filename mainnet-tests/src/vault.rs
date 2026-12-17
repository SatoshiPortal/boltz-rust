//! Where the wallet seed and the swap records live: a local directory named
//! by an environment variable, never inside a git repository.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use bip39::Mnemonic;

pub const WALLET_DIR_ENV: &str = "BOLTZ_MAINNET_WALLET_DIR";

const SEED_FILE: &str = "seed";
const SWAPS_DIR: &str = "swaps";
const NEXT_KEY_INDEX_FILE: &str = "next_key_index";

pub struct Vault {
    dir: PathBuf,
}

impl Vault {
    /// Opens the directory named by [`WALLET_DIR_ENV`], creating it when
    /// missing. Refuses a directory inside a git repository or readable by
    /// anyone but its owner.
    pub fn open() -> Result<Self> {
        let dir = std::env::var_os(WALLET_DIR_ENV)
            .map(PathBuf::from)
            .with_context(|| format!("{WALLET_DIR_ENV} is not set"))?;
        if !dir.is_absolute() {
            bail!("{WALLET_DIR_ENV} has to be an absolute path");
        }
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let dir = dir.canonicalize()?;
        refuse_git_repository(&dir)?;
        refuse_shared_access(&dir)?;
        fs::create_dir_all(dir.join(SWAPS_DIR))?;
        Ok(Self { dir })
    }

    pub fn has_seed(&self) -> bool {
        self.dir.join(SEED_FILE).exists()
    }

    /// Writes a fresh 12-word seed, readable by its owner only. Never
    /// overwrites an existing one.
    pub fn create_seed(&self) -> Result<()> {
        let mnemonic = Mnemonic::generate(12)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.dir.join(SEED_FILE))
            .context("A seed already exists in the wallet directory")?;
        file.write_all(mnemonic.to_string().as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    pub fn mnemonic(&self) -> Result<Mnemonic> {
        let path = self.dir.join(SEED_FILE);
        refuse_shared_access(&path)?;
        let words = fs::read_to_string(&path).context("No seed in the wallet directory")?;
        Ok(Mnemonic::parse(words.trim())?)
    }

    /// Hands out the next swap key index and records it before it is used.
    pub fn take_key_index(&self, at_least: u64) -> Result<u64> {
        let path = self.dir.join(NEXT_KEY_INDEX_FILE);
        let stored = match fs::read_to_string(&path) {
            Ok(text) => text.trim().parse::<u64>()?,
            Err(_) => 0,
        };
        let index = stored.max(at_least);
        fs::write(&path, (index + 1).to_string())?;
        Ok(index)
    }

    pub fn swap_path(&self, swap_id: &str) -> PathBuf {
        self.dir.join(SWAPS_DIR).join(format!("{swap_id}.json"))
    }

    pub fn swap_files(&self) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(self.dir.join(SWAPS_DIR))? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }
}

fn refuse_git_repository(dir: &Path) -> Result<()> {
    for ancestor in dir.ancestors() {
        if ancestor.join(".git").exists() {
            bail!(
                "{} is inside the git repository at {}: the seed must never live in a repository",
                dir.display(),
                ancestor.display()
            );
        }
    }
    Ok(())
}

fn refuse_shared_access(path: &Path) -> Result<()> {
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} is accessible to other users (mode {:o})",
            path.display(),
            mode & 0o777
        );
    }
    Ok(())
}
