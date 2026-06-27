mod browser;
use std::fs::File;
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::num::NonZero;
use std::path::Path;

use crate::ecdc::{EcdcError, decrypt_vault, encrypt_vault};
use crate::{Mode, Salt, creation, hash_str_with_salt, reconstruct_key};
use shardlib::Shares;

// FILE FORMAT
// Byte 1-8:   magic bytes, b"shrdlock"
// Byte 9:     spec byte
// Byte 10:    threshold byte
// Byte 11:    mode byte — 0x00 = Vault, 0xFF = Normal
// Byte 12-35: argon2 salt (24 bytes, plaintext)
// Byte 36+:   ciphertext (XChaCha20-Poly1305; ecdc appends the 24-byte xchacha nonce at end)
const MAGIC_OFFSET: usize = 0;
const SPEC_OFFSET: usize = 8;
const THRESHOLD_OFFSET: usize = SPEC_OFFSET + 1;
const MODE_OFFSET: usize = THRESHOLD_OFFSET + 1;
const SALT_OFFSET: usize = MODE_OFFSET + 1;
const CIPHERTEXT_OFFSET: usize = SALT_OFFSET + 1;

const MAGIC: &[u8; 8] = b"shrdlock";
const SPEC_BYTE: u8 = 0x01;
const MODE_VAULT: u8 = 0x00;
const MODE_NORMAL: u8 = 0xFF;

pub enum Error {
    Io(io::Error),
    BadMagic,
    UnknownMode(u8),
    Ecdc,
    Creation,
    PasswordMismatch,
    InvalidInput(String),
    BadShareFile { path: String, reason: &'static str },
    IncorrectShares,
    WrongPassword,
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<EcdcError> for Error {
    fn from(_: EcdcError) -> Self {
        Self::Ecdc
    }
}
impl From<crate::Error> for Error {
    fn from(_: crate::Error) -> Self {
        Self::Creation
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO error: {e}"),
            Self::BadMagic => write!(f, "Not a shrdlock file (bad magic bytes)"),
            Self::UnknownMode(b) => write!(f, "Unknown mode byte: 0x{b:02X}"),
            Self::Ecdc => write!(f, "Encryption/decryption error"),
            Self::Creation => write!(f, "Vault creation error"),
            Self::PasswordMismatch => write!(f, "Passwords do not match"),
            Self::InvalidInput(msg) => write!(f, "Invalid input: {msg}"),
            Self::BadShareFile { path, reason } => {
                write!(f, "Bad share file '{path}': {reason}")
            }
            Self::WrongPassword => write!(f, "Wrong password (decryption failed)"),
            Self::IncorrectShares => write!(f, "Wrong Shares(decryption failed)"),
        }
    }
}

/// Prompt the user for a line of input, printing `prompt` first.
fn prompt(prompt: &str) -> Result<String, io::Error> {
    print!("{prompt}");
    io::stdout().flush()?;
    let stdin = io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

/// Read and validate the magic bytes + salt, then return (`mode_byte`, salt).
/// The file cursor is left just after the salt (i.e. at byte 35 / the ciphertext region).
fn get_mode_salt(file: &mut File) -> Result<(u8, Salt), Error> {
    file.seek(SeekFrom::Start(MAGIC_OFFSET as u64))?;

    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(Error::BadMagic);
    }

    // Skip the spec and threshold byte.
    file.seek(SeekFrom::Start(MODE_OFFSET as u64))?;

    let mut mode = [0u8; 1];
    file.read_exact(&mut mode)?;
    file.seek(SeekFrom::Start(CIPHERTEXT_OFFSET as u64))?;
    let mut salt = shardlib::Zeroizing::new([0u8; 24]);
    file.read_exact(salt.as_mut())?;

    Ok((mode[0], salt))
}

/// Read all remaining bytes from the current file cursor position.
fn read_ciphertext(file: &mut File) -> Result<Vec<u8>, io::Error> {
    let mut buf = Vec::new();
    file.seek(SeekFrom::Start(CIPHERTEXT_OFFSET as u64))?;
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Entry point called from `main`. Asks the user for a file, reads the header,
/// and dispatches to the appropriate handler.
pub fn run() -> Result<(), Error> {
    let path_str = prompt("Enter vault file path: ")?;
    let path = Path::new(&path_str);

    let mut file = match File::options().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_vault(path)?;
            return Ok(());
        }
        Err(e) => return Err(Error::from(e)),
    };

    let (mode_byte, salt) = get_mode_salt(&mut file)?;
    let mut version = [0u8];
    file.seek(SeekFrom::Start(SPEC_OFFSET as u64))?;
    file.read_exact(&mut version)?;
    match version[0] {
        SPEC_BYTE => (),
        _ => {
            return Err(Error::InvalidInput(format!(
                "ERROR: Bad Version. You are on a version expecting {SPEC_BYTE}, but this vault is {}",
                version[0]
            )));
        }
    }
    match mode_byte {
        MODE_VAULT => {
            let prefix = prompt("Enter share prefix: ")?;
            vault_mode_handle(&prefix, salt, &mut file, path)?;
        }
        MODE_NORMAL => {
            normal_handle(path, &salt, &mut file)?;
        }
        other => return Err(Error::UnknownMode(other)),
    }

    Ok(())
}

// ── Implementations ───────────────────────────────────────────────────────────

pub fn create_vault(path: &Path) -> Result<(), Error> {
    // 1. Choose mode.
    let mode_str = prompt("Mode? [vault/normal]: ")?;
    let (mode, mode_byte) = match mode_str.to_ascii_lowercase().trim() {
        "vault" => (Mode::Vault, MODE_VAULT),
        "normal" => (Mode::Normal, MODE_NORMAL),
        other => {
            return Err(Error::InvalidInput(format!(
                "unknown mode '{other}', expected 'vault' or 'normal'"
            )));
        }
    };

    // 2. Threshold and share count.
    //    Both modes generate recovery shares — in Normal mode the password is the
    //    primary unlock path and shares are a recovery fallback.
    println!("IMPORTANT: These shares are incredibly sensitive. Distribute them accordingly.");
    println!(
        "It is HIGHLY recommended you keep the shares with trusted family members so that in case of emergency others can unlock it."
    );
    println!(
        "In addition, it is recommended to make sure no single person in isolation can unlock the vault."
    );
    let label = match mode {
        Mode::Vault => "Threshold (minimum shares to unlock): ",
        Mode::Normal => "Recovery threshold (minimum shares to recover access): ",
    };
    let t: u8 = prompt(label)?
        .parse()
        .map_err(|_| Error::InvalidInput("threshold must be 1–255".into()))?;
    let n: u8 = prompt("Total shares to generate: ")?
        .parse()
        .map_err(|_| Error::InvalidInput("share count must be 1–255".into()))?;
    if t > n {
        return Err(Error::InvalidInput(
            "threshold cannot exceed total share count".into(),
        ));
    }
    let threshold =
        NonZero::new(t).ok_or_else(|| Error::InvalidInput("threshold must be ≥ 1".into()))?;
    let shares =
        NonZero::new(n).ok_or_else(|| Error::InvalidInput("share count must be ≥ 1".into()))?;
    // 3. Collect and confirm master password via rpassword (no echo).
    let password = rpassword::prompt_password("Master password: ").map_err(Error::Io)?;
    let confirm = rpassword::prompt_password("Confirm password: ").map_err(Error::Io)?;
    if password != confirm {
        return Err(Error::PasswordMismatch);
    }

    // 4. Derive key, build Vault, split into Shares.  Salt is returned separately
    //    so we can write it plaintext into the file header for re-derivation on open.
    let (vault, share_set, key, salt) = creation(mode, threshold, shares, &password)?;

    // 5. Encrypt.
    let ciphertext = encrypt_vault(&key, &vault)?;

    // 6. Write vault file.
    {
        let mut file = File::options().write(true).create_new(true).open(path)?;

        file.write_all(MAGIC)?; // bytes  1-8
        file.write_all(&[SPEC_BYTE])?; // byte   9: spec (reserved)
        file.write_all(&[t])?; // byte 10: threshold
        file.write_all(&[mode_byte])?; // byte  11: mode
        file.write_all(salt.as_ref())?; // bytes 12-35: argon2 salt (plaintext)
        file.write_all(&ciphertext)?; // bytes 36+: ciphertext
    }

    // 7. Write share sidecar files.
    let base = path.to_string_lossy();
    for (i, share) in share_set.as_vec().iter().enumerate() {
        let share_path = format!("{base}.share{}", i + 1);
        let mut sf = File::create(&share_path)?;
        sf.write_all(share.as_ref())?;
    }

    println!(
        "Vault created at '{}' with {} share(s) (threshold {}).",
        path.display(),
        shares,
        threshold,
    );

    Ok(())
}

/// Load `n` share sidecar files from `<prefix>.share1` … `<prefix>.shareN`.
/// Each file must be exactly 65 bytes (1-byte x-index + 64-byte U512).
fn load_shares(prefix: &str, n: u8) -> Result<Shares, Error> {
    let _n_nz = NonZero::new(n)
        .ok_or_else(|| Error::InvalidInput("must provide at least 1 share".into()))?;
    let mut raw: Vec<[u8; 65]> = Vec::with_capacity(n as usize);
    for i in 1..=255 {
        let share_path = format!("{prefix}.share{i}");
        let Ok(mut sf) = File::open(&share_path) else {
            continue;
        };
        let mut buf = [0u8; 65];
        sf.read_exact(&mut buf).map_err(|_| Error::BadShareFile {
            path: share_path.clone(),
            reason: "file is not exactly 65 bytes",
        })?;
        if sf.metadata()?.len() != 65 {
            return Err(Error::BadShareFile {
                path: share_path,
                reason: "file is not exactly 65 bytes",
            });
        }
        raw.push(buf);
        if raw.len() == n as usize {
            break;
        }
    }
    if raw.len() < n as usize {
        Err(Error::InvalidInput("Not Enough Shares".to_string()))
    } else {
        Ok(Shares::from_slice(&raw))
    }
}

/// Prompt for a share count, load the share files, and reconstruct the key.
fn unlock_via_shares(prefix: &str, threshold: u8) -> Result<crate::Key, Error> {
    let n_nz = NonZero::new(threshold)
        .ok_or_else(|| Error::InvalidInput("must provide at least 1 share".into()))?;
    let shares = load_shares(prefix, threshold)?;
    reconstruct_key(&shares, n_nz).map_err(Into::into)
}

/// Handle a vault-mode file.
/// Collects share files from disk using `prefix`, reconstructs the key via Shamir,
/// decrypts the vault, then hands off to the browser.
pub fn vault_mode_handle(
    prefix: &str,
    _salt: Salt,
    file: &mut File,
    path: &Path,
) -> Result<(), Error> {
    let mut threshold = [0u8];
    file.seek(SeekFrom::Start(THRESHOLD_OFFSET as u64))?;
    file.read_exact(&mut threshold)?;
    let key = unlock_via_shares(prefix, threshold[0])?;
    let ciphertext = read_ciphertext(file)?;
    let vault = decrypt_vault(&key, &ciphertext).map_err(|_| Error::IncorrectShares)?;
    browser::vault_browser(browser::BrowserState {
        vault,
        key,
        path: path.to_owned(),
    })
    .map_err(Error::Io)
}

/// Handle a normal-mode file.
/// Tries password first; if decryption fails, offers share-based recovery as a fallback.
/// Share files are assumed to live alongside the vault as `<path>.share1`, `.share2`, …
pub fn normal_handle(path: &Path, salt: &Salt, file: &mut File) -> Result<(), Error> {
    let ciphertext = read_ciphertext(file)?;

    // 1. Try password unlock first.
    let password = rpassword::prompt_password("Master password: ").map_err(Error::Io)?;
    let key = hash_str_with_salt(&password, salt)?;

    if let Ok(vault) = decrypt_vault(&key, &ciphertext) {
        return browser::vault_browser(browser::BrowserState {
            vault,
            key,
            path: path.to_owned(),
        })
        .map_err(Error::Io);
    }

    // 2. Password failed — offer share recovery.
    println!("Wrong password.");
    let choice = prompt("Recover via shares? [y/N]: ")?;
    if !matches!(choice.to_ascii_lowercase().trim(), "y" | "yes") {
        return Err(Error::WrongPassword);
    }

    // Share files live next to the vault: <path>.share1, .share2, …
    let prefix = path.to_string_lossy();
    let mut threshold = [0u8];
    file.seek(SeekFrom::Start(THRESHOLD_OFFSET as u64))?;
    file.read_exact(&mut threshold)?;
    let key = unlock_via_shares(&prefix, threshold[0])?;
    let vault = decrypt_vault(&key, &ciphertext).map_err(|_| Error::IncorrectShares)?;

    browser::vault_browser(browser::BrowserState {
        vault,
        key,
        path: path.to_owned(),
    })
    .map_err(Error::Io)
}
