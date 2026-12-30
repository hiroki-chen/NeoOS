//! Local account files. Read a fresh snapshot for every authorization check.
use super::Result;
use alloc::{string::String, vec, vec::Vec};
use core::ffi::CStr;
use neoos_libc::{self as sys, File, Stat};
use zeroize::Zeroizing;

const MAX_FILE_SIZE: usize = 256 * 1024;
const PASSWD: &CStr = c"/etc/passwd";
const GROUP: &CStr = c"/etc/group";
const SHADOW: &CStr = c"/etc/shadow";
const TEMP: &CStr = c"/etc/.neoos-passwd.tmp";
const UNTRUSTED: &str = "untrusted account files";
const INVALID: &str = "invalid account database";
const UPDATE: &str = "passwd: cannot update account database";

#[derive(Debug, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    shadow: bool,
    initial: bool,
}

fn trusted(stat: &Stat, directory: bool, private: bool) -> bool {
    let kind = if directory { 0o040000 } else { 0o100000 };
    let forbidden = if private { 0o077 } else { 0o022 };
    stat.uid == 0 && stat.mode & 0o170000 == kind && stat.mode & forbidden == 0
}

pub fn check_paths() -> Result<()> {
    for path in [c"/", c"/etc", PASSWD, GROUP] {
        let stat = sys::lstat(path).map_err(|_| UNTRUSTED)?;
        if !trusted(&stat, path == c"/" || path == c"/etc", false) {
            return Err(UNTRUSTED);
        }
    }
    Ok(())
}

fn read(path: &CStr) -> Result<Zeroizing<String>> {
    let file = match File::open(path, sys::NOFOLLOW) {
        Ok(f) => f,
        Err(sys::ENOENT) if path == SHADOW => return Ok(Zeroizing::new(String::new())),
        _ => return Err(UNTRUSTED),
    };
    let stat = file.stat().map_err(|_| UNTRUSTED)?;
    if !trusted(&stat, false, path == SHADOW) {
        return Err(UNTRUSTED);
    }
    // Keep the snapshot and its replacement within the user process heap.
    if stat.size > MAX_FILE_SIZE as u64 {
        return Err("account file too large");
    }
    let mut bytes = vec![0; stat.size as usize];
    let mut rest = &mut bytes[..];
    while !rest.is_empty() {
        let n = file.read(rest).map_err(|_| INVALID)?;
        if n == 0 {
            return Err(INVALID);
        }
        rest = &mut rest[n..];
    }
    if file.read(&mut [0]).map_err(|_| INVALID)? != 0 || bytes.contains(&0) {
        return Err(INVALID);
    }
    String::from_utf8(bytes)
        .map(Zeroizing::new)
        .map_err(|_| INVALID)
}

fn id(value: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|n| *n != u32::MAX)
        .ok_or(INVALID)
}

fn records(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
}

fn find(text: &str, matches: impl Fn(&str, u32) -> bool) -> Result<Option<Account>> {
    let mut found = None;
    for line in records(text) {
        let mut fields = line.split(':');
        let [Some(name), Some(pw), Some(uid), Some(gid), Some(_), Some(home), Some(shell), None] =
            core::array::from_fn(|_| fields.next())
        else {
            return Err(INVALID);
        };
        let uid = id(uid)?;
        if !matches(name, uid) {
            continue;
        }
        if name.is_empty() || found.is_some() {
            return Err(INVALID);
        }
        found = Some(Account {
            name: name.into(),
            uid,
            gid: id(gid)?,
            home: home.into(),
            shell: shell.into(),
            shadow: pw == "x",
            initial: pw == "!",
        });
    }
    Ok(found)
}

pub fn by_name(name: &str) -> Result<Option<Account>> {
    find(&read(PASSWD)?, |n, _| n == name)
}

pub fn by_uid(uid: usize) -> Result<Option<Account>> {
    find(&read(PASSWD)?, |_, u| u as usize == uid)
}

fn groups(text: &str, user: &Account) -> Result<(Vec<u32>, bool)> {
    let mut ids = vec![user.gid];
    let mut sudo = None;
    for line in records(text) {
        let mut fields = line.splitn(4, ':');
        let name = fields.next().ok_or(INVALID)?;
        fields.next().ok_or(INVALID)?;
        let gid = id(fields.next().ok_or(INVALID)?)?;
        let members = fields.next().ok_or(INVALID)?;
        let member = gid == user.gid || members.split(',').any(|n| n == user.name);
        if name == "sudo" && sudo.replace(member).is_some() {
            return Err(INVALID);
        }
        if member && gid != user.gid {
            ids.push(gid);
        }
    }
    Ok((ids, sudo.unwrap_or(false)))
}

pub fn group_ids(user: &Account) -> Result<Vec<u32>> {
    Ok(groups(&read(GROUP)?, user)?.0)
}

pub fn may_sudo(user: &Account) -> Result<bool> {
    Ok(groups(&read(GROUP)?, user)?.1)
}

pub fn first_boot() -> Result<bool> {
    if !matches!(sys::lstat(SHADOW), Err(sys::ENOENT))
        || !sys::lstat(c"/etc/.neoos-accounts").is_ok_and(|s| trusted(&s, false, false))
    {
        return Ok(false);
    }
    Ok(by_name("root")?.is_some_and(|u| u.uid == 0 && u.initial))
}

pub fn hash(user: &Account) -> Result<Option<Zeroizing<String>>> {
    if !user.shadow {
        return Ok(None);
    }
    let text = read(SHADOW)?;
    let mut rows = records(&text).filter_map(|line| {
        let (name, rest) = line.split_once(':')?;
        (name == user.name).then_some(rest)
    });
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    if rows.next().is_some() {
        return Err(INVALID);
    }
    let (hash, _) = row.split_once(':').ok_or(INVALID)?;
    Ok(hash
        .starts_with("$6$")
        .then(|| Zeroizing::new(String::from(hash))))
}

// Only replace the password field. Preserve comments, other users and aging fields.
fn rewrite(text: &str, name: &str, value: &str, shadow: bool) -> Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(
        text.len() + name.len() + value.len() + 16,
    ));
    let mut found = false;
    for line in text.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix(name).and_then(|r| r.strip_prefix(':')) {
            if found {
                return Err(INVALID);
            }
            found = true;
            let tail = rest.find(':').ok_or(INVALID)?;
            out.push_str(name);
            out.push(':');
            out.push_str(value);
            out.push_str(&rest[tail..]);
        } else {
            out.push_str(line);
        }
    }
    if !found {
        if !shadow {
            return Err(INVALID);
        }
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(name);
        out.push(':');
        out.push_str(value);
        out.push_str(":::::::\n");
    }
    // Never install a replacement that a subsequent login cannot read.
    if out.len() > MAX_FILE_SIZE {
        return Err("account file too large");
    }
    Ok(out)
}

fn update(path: &CStr, name: &str, value: &str) -> Result<()> {
    let file = File::create_new(TEMP).map_err(|_| "passwd: account database busy")?;
    let result = (|| {
        let contents = rewrite(&read(path)?, name, value, path == SHADOW)?;
        file.write_all(contents.as_bytes()).map_err(|_| UPDATE)?;
        file.chmod(if path == SHADOW { 0o600 } else { 0o644 })
            .map_err(|_| UPDATE)?;
        file.sync().map_err(|_| UPDATE)?;
        drop(file);
        sys::rename(TEMP, path).map_err(|_| UPDATE)
    })();
    if result.is_err() {
        let _ = sys::unlink(TEMP);
    }
    result
}

pub fn set_hash(user: &Account, value: &str) -> Result<()> {
    update(SHADOW, &user.name, value)?;
    if !user.shadow {
        update(PASSWD, &user.name, "x")?;
    }
    sys::sync().map_err(|_| UPDATE)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEO: &str = "neo:x:1000:1000:NeoOS user:/home/neo:/bin/bash\n";

    #[test]
    fn invalid_and_ambiguous_identities_fail_closed() {
        assert_eq!(id("4294967295"), Err(INVALID));
        assert_eq!(id("-1"), Err(INVALID));
        assert_eq!(find(&NEO.repeat(2), |_, uid| uid == 1000), Err(INVALID));
        assert_eq!(find(NEO, |name, _| name == "ne"), Ok(None));
        assert_eq!(find("neo:x:0:0", |_, _| true), Err(INVALID));
    }

    #[test]
    fn membership_is_exact_and_revocable() {
        let neo = find(NEO, |_, _| true).unwrap().unwrap();
        let group = "users:x:100:neo\nsudo:x:101:neon,neo\n";
        assert_eq!(groups(group, &neo), Ok((vec![1000, 100, 101], true)));
        assert_eq!(groups("sudo:x:101:neon", &neo), Ok((vec![1000], false)));
        assert_eq!(groups("sudo:x:1000:", &neo), Ok((vec![1000], true)));
        assert_eq!(groups(&group.repeat(2), &neo), Err(INVALID));
    }

    #[test]
    fn replacement_preserves_other_accounts_and_aging_fields() {
        let old = "# keep\nneon:!:41::::::\nneo:old:42::::::\n";
        let new = rewrite(old, "neo", "!", true).unwrap();
        assert_eq!(&*new, "# keep\nneon:!:41::::::\nneo:!:42::::::\n");
        let new = rewrite("root:!:::::::", "neo", "!", true).unwrap();
        assert_eq!(&*new, "root:!:::::::\nneo:!:::::::\n");
        assert!(rewrite(&old.repeat(2), "neo", "x", true).is_err());
        assert!(rewrite(NEO, "missing", "x", false).is_err());
        assert!(rewrite(&"#".repeat(MAX_FILE_SIZE), "neo", "!", true).is_err());
    }

    #[test]
    fn shadow_must_be_private_regular_and_owned_by_root() {
        let mut stat = Stat::default();
        stat.mode = 0o100600;
        assert!(trusted(&stat, false, true));
        stat.uid = 1000;
        assert!(!trusted(&stat, false, true));
        stat.uid = 0;
        stat.mode = 0o100644;
        assert!(!trusted(&stat, false, true));
        assert!(trusted(&stat, false, false));
        stat.mode = 0o120600;
        assert!(!trusted(&stat, false, true));
    }
}
