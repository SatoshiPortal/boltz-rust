//! Where the wallet seed and the swap records live: a local directory named
//! by an environment variable, never inside a git repository.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use bip39::Mnemonic;
use serde_json::Value;

use crate::shared::{create_file, replace_file};

pub const WALLET_DIR_ENV: &str = "BOLTZ_MAINNET_WALLET_DIR";

const SEED_FILE: &str = "seed";
const SWAPS_DIR: &str = "swaps";
const LIGHTNING_SWAPS_DIR: &str = "lightning-swaps";
const NEXT_KEY_INDEX_FILE: &str = "next_key_index";
const KEY_INDEX_LOCK_FILE: &str = "next_key_index.lock";

const MAX_SWAP_ID_LEN: usize = 64;
/// Swap keys are derived at non-hardened indices. The headroom keeps the
/// counter usable after the last index accepted.
const MAX_KEY_INDEX: u64 = (1 << 31) - 1 - 1_000;
/// The most Boltz can move the local counter ahead at once.
const MAX_KEY_INDEX_JUMP: u64 = 1_000;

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
        Self::at(dir)
    }

    pub(crate) fn at(dir: PathBuf) -> Result<Self> {
        ensure!(
            dir.is_absolute(),
            "{WALLET_DIR_ENV} has to be an absolute path"
        );
        let existing = dir
            .ancestors()
            .find(|ancestor| ancestor.exists())
            .context("The wallet directory has no existing parent")?;
        refuse_git_repository(&existing.canonicalize()?)?;
        create_private_dir(&dir)?;
        let dir = dir.canonicalize()?;
        refuse_git_repository(&dir)?;
        refuse_shared_access(&dir)?;
        create_private_dir(&dir.join(SWAPS_DIR))?;
        create_private_dir(&dir.join(LIGHTNING_SWAPS_DIR))?;
        Ok(Self { dir })
    }

    /// Whether anything is at the place of the seed, usable or not.
    pub fn has_seed(&self) -> bool {
        self.dir.join(SEED_FILE).symlink_metadata().is_ok()
    }

    /// Writes a fresh 12-word seed, readable by its owner only. Never
    /// overwrites an existing one, and leaves nothing behind when it fails.
    pub fn create_seed(&self) -> Result<()> {
        let mnemonic = Mnemonic::generate(12)?;
        create_file(&self.dir.join(SEED_FILE), mnemonic.to_string().as_bytes())
    }

    pub fn mnemonic(&self) -> Result<Mnemonic> {
        let path = self
            .dir
            .join(SEED_FILE)
            .canonicalize()
            .context("No seed in the wallet directory")?;
        let parent = path.parent().context("The seed has a directory")?;
        refuse_git_repository(parent)?;
        refuse_shared_access(&path)?;
        let words = fs::read_to_string(&path)?;
        ensure!(
            !words.trim().is_empty(),
            "The seed file is empty. Restore it from a backup: no new seed is made in its place"
        );
        Ok(Mnemonic::parse(words.trim())?)
    }

    /// Hands out the next swap key index and records it before it is used.
    /// The preimage comes from the key, so an index given out twice would
    /// let Boltz take the second swap with the preimage of the first. The
    /// index is therefore above the counter, above every index in the stored
    /// records and at least `floor`, and the counter is locked meanwhile and
    /// replaced in one step.
    pub fn take_key_index(&self, floor: u64) -> Result<u64> {
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join(KEY_INDEX_LOCK_FILE))?;
        lock.lock()?;
        let path = self.dir.join(NEXT_KEY_INDEX_FILE);
        let counter = match fs::read_to_string(&path) {
            Ok(text) => Some(
                text.trim()
                    .parse::<u64>()
                    .with_context(|| format!("{} holds no number", path.display()))?,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let index = next_index(counter, self.highest_recorded_index()?, floor)?;
        replace_file(&path, (index + 1).to_string().as_bytes())?;
        Ok(index)
    }

    /// The highest key index any stored record names. A record that cannot
    /// be read is an error: its key could be given out again.
    fn highest_recorded_index(&self) -> Result<Option<u64>> {
        let mut highest = None;
        let files = [self.swap_files()?, self.lightning_swap_files()?].concat();
        for path in files {
            let record: Value = serde_json::from_slice(&fs::read(&path)?)
                .with_context(|| format!("Unreadable record {}", path.display()))?;
            let indices: Vec<u64> = ["claim_key_index", "refund_key_index", "key_index"]
                .iter()
                .filter_map(|name| record.get(name).and_then(Value::as_u64))
                .collect();
            ensure!(!indices.is_empty(), "{} names no key index", path.display());
            highest = highest.max(indices.into_iter().max());
        }
        Ok(highest)
    }

    pub fn swap_path(&self, swap_id: &str) -> Result<PathBuf> {
        record_path(&self.dir.join(SWAPS_DIR), swap_id)
    }

    pub fn swap_files(&self) -> Result<Vec<PathBuf>> {
        json_files(&self.dir.join(SWAPS_DIR))
    }

    pub fn lightning_swap_path(&self, swap_id: &str) -> Result<PathBuf> {
        record_path(&self.dir.join(LIGHTNING_SWAPS_DIR), swap_id)
    }

    pub fn lightning_swap_files(&self) -> Result<Vec<PathBuf>> {
        json_files(&self.dir.join(LIGHTNING_SWAPS_DIR))
    }
}

/// The lowest key index no swap has used, from the highest one Boltz reports
/// (-1 for none).
pub(crate) fn checked_floor(highest: i64) -> Result<u64> {
    let floor = highest
        .checked_add(1)
        .and_then(|floor| u64::try_from(floor).ok())
        .filter(|floor| *floor <= MAX_KEY_INDEX);
    floor.with_context(|| format!("Boltz reports an impossible highest key index: {highest}"))
}

fn next_index(counter: Option<u64>, recorded: Option<u64>, floor: u64) -> Result<u64> {
    let after_records = recorded.map_or(0, |index| index.saturating_add(1));
    let local = counter.unwrap_or(0).max(after_records);
    ensure!(
        floor <= local.saturating_add(MAX_KEY_INDEX_JUMP),
        "Boltz reports key indices up to {floor}, far above the local counter at {local}; not following it"
    );
    let index = local.max(floor);
    ensure!(index <= MAX_KEY_INDEX, "No swap keys are left");
    Ok(index)
}

/// Where the record of a swap is stored. The id comes from Boltz and becomes
/// a file name, so anything but letters and digits is refused.
fn record_path(dir: &Path, swap_id: &str) -> Result<PathBuf> {
    ensure!(
        (1..=MAX_SWAP_ID_LEN).contains(&swap_id.len())
            && swap_id.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "Refused a swap id that is not 1 to {MAX_SWAP_ID_LEN} letters and digits: {swap_id:?}"
    );
    Ok(dir.join(format!("{swap_id}.json")))
}

fn json_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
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

fn create_private_dir(dir: &Path) -> Result<()> {
    Ok(fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?)
}

fn refuse_git_repository(dir: &Path) -> Result<()> {
    for ancestor in dir.ancestors() {
        let bare = ancestor.join("HEAD").is_file()
            && ancestor.join("objects").is_dir()
            && ancestor.join("refs").is_dir();
        if bare || ancestor.join(".git").exists() {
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

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// A private directory that is removed again.
    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            let name = format!(
                "boltz-mainnet-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let dir = std::env::temp_dir().canonicalize().unwrap().join(name);
            create_private_dir(&dir).unwrap();
            Self(dir)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::testing::TempDir;
    use super::*;
    use crate::shared::{store, store_new};

    fn vault(dir: &TempDir) -> Vault {
        Vault::at(dir.path().to_path_buf()).unwrap()
    }

    fn counter(dir: &TempDir) -> String {
        fs::read_to_string(dir.path().join(NEXT_KEY_INDEX_FILE)).unwrap()
    }

    #[test]
    fn hostile_swap_ids_are_refused() {
        let dir = TempDir::new();
        let vault = vault(&dir);
        let long = "a".repeat(65);
        for id in [
            "../x", "/abs", "", "a/b", "a.b", "a\0b", "\u{e4}", "..", &long,
        ] {
            assert!(vault.swap_path(id).is_err(), "{id:?}");
            assert!(vault.lightning_swap_path(id).is_err(), "{id:?}");
        }
        assert!(vault.swap_path("28FBaznSfyFe").is_ok());
        assert!(vault.swap_path(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn a_taken_swap_id_leaves_the_first_record_intact() {
        let dir = TempDir::new();
        let path = vault(&dir).swap_path("abc").unwrap();
        store_new(&path, &"first").unwrap();
        assert!(store_new(&path, &"second").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "\"first\"");
        store(&path, &"updated").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "\"updated\"");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn boltz_cannot_push_the_counter_out_of_range() {
        for highest in [i64::MAX, i64::MIN, -2, 1 << 31, MAX_KEY_INDEX as i64] {
            assert!(checked_floor(highest).is_err(), "{highest}");
        }
        assert_eq!(checked_floor(-1).unwrap(), 0);
        assert_eq!(checked_floor(37).unwrap(), 38);

        let dir = TempDir::new();
        let vault = vault(&dir);
        assert_eq!(vault.take_key_index(38).unwrap(), 38);
        assert!(vault.take_key_index(500_000).is_err());
        assert_eq!(counter(&dir), "39");
        assert_eq!(vault.take_key_index(0).unwrap(), 39);
    }

    #[test]
    fn only_a_missing_counter_starts_from_the_records() {
        let dir = TempDir::new();
        let vault = vault(&dir);
        fs::write(
            vault.swap_path("a").unwrap(),
            r#"{"claim_key_index":4,"refund_key_index":5}"#,
        )
        .unwrap();
        fs::write(
            vault.lightning_swap_path("b").unwrap(),
            r#"{"key_index":9}"#,
        )
        .unwrap();
        assert_eq!(vault.take_key_index(0).unwrap(), 10);
        fs::write(dir.path().join(NEXT_KEY_INDEX_FILE), "3").unwrap();
        assert_eq!(vault.take_key_index(0).unwrap(), 10);
        for broken in ["", " ", "x"] {
            fs::write(dir.path().join(NEXT_KEY_INDEX_FILE), broken).unwrap();
            assert!(vault.take_key_index(0).is_err(), "{broken:?}");
            assert_eq!(counter(&dir), broken);
        }
    }

    #[test]
    fn an_unreadable_record_stops_new_keys() {
        let dir = TempDir::new();
        let vault = vault(&dir);
        fs::write(vault.swap_path("a").unwrap(), "{").unwrap();
        assert!(vault.take_key_index(0).is_err());
    }

    #[test]
    fn keys_taken_at_once_are_all_different() {
        let dir = TempDir::new();
        let vault = vault(&dir);
        let mut taken = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| vault.take_key_index(0).unwrap()))
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect::<Vec<_>>()
        });
        taken.sort_unstable();
        assert_eq!(taken, (0..8).collect::<Vec<_>>());
    }

    #[test]
    fn repositories_are_refused_before_anything_is_created() {
        let dir = TempDir::new();
        let work = dir.path().join("work");
        fs::create_dir_all(work.join(".git")).unwrap();
        assert!(Vault::at(work.join("new/wallet")).is_err());
        assert!(!work.join("new").exists());

        let bare = dir.path().join("bare");
        fs::create_dir_all(bare.join("objects")).unwrap();
        fs::create_dir_all(bare.join("refs")).unwrap();
        fs::write(bare.join("HEAD"), "ref: refs/heads/main").unwrap();
        assert!(Vault::at(bare.join("wallet")).is_err());
        assert!(!bare.join("wallet").exists());
    }

    #[test]
    fn a_seed_is_made_once_and_never_empty() {
        let dir = TempDir::new();
        let vault = vault(&dir);
        assert!(!vault.has_seed() && vault.mnemonic().is_err());
        vault.create_seed().unwrap();
        let seed = vault.mnemonic().unwrap();
        assert!(vault.create_seed().is_err());
        assert!(vault.mnemonic().unwrap() == seed);

        fs::write(dir.path().join(SEED_FILE), "").unwrap();
        assert!(vault.has_seed());
        let error = vault.mnemonic().unwrap_err().to_string();
        assert!(error.contains("empty"), "{error}");
    }

    #[test]
    fn a_seed_linked_into_a_repository_is_refused() {
        let dir = TempDir::new();
        let vault = vault(&dir);
        vault.create_seed().unwrap();
        let work = dir.path().join("work");
        fs::create_dir_all(work.join(".git")).unwrap();
        fs::rename(dir.path().join(SEED_FILE), work.join("seed")).unwrap();
        symlink(work.join("seed"), dir.path().join(SEED_FILE)).unwrap();
        let error = vault.mnemonic().unwrap_err().to_string();
        assert!(error.contains("repository"), "{error}");
    }
}
