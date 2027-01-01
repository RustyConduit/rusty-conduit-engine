//! Warnings about secrets that others could read: files open to other users, and secrets
//! written inline. They only warn; the CLI logs them at startup and in `validate`.

use std::path::Path;

/// A warning when `path` exists and its group or other users have any permission on it (a mode
/// beyond `0o600`, such as `0o640`). `label` names the setting, for example
/// `auth.password_file`. Symbolic links are followed.
///
/// `None` when the file is private, when it cannot be looked at (reading it reports that), and
/// always on systems without Unix permissions.
#[cfg(unix)]
pub fn check_secret_file_permissions(path: &Path, label: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then(|| {
        format!(
            "{label} {} is accessible to other users (mode {mode:04o}); restrict it with chmod 600",
            path.display()
        )
    })
}

/// Always `None`: this system has no Unix permissions.
#[cfg(not(unix))]
pub fn check_secret_file_permissions(_path: &Path, _label: &str) -> Option<String> {
    None
}

/// The warning for a secret written in clear text in `source` (where it was found, for example
/// `the config file` or `the command line`) instead of in a file of its own. `label` names the
/// setting, for example `mitm.ca_passphrase`. Never pass the secret itself.
pub fn inline_secret_warning(source: &str, label: &str) -> String {
    format!(
        "{label} is set in clear text in {source}; prefer a separate file that only its owner can \
         read (mode 0600)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_files_open_to_others_are_reported() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("secret-mode-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret");
        fs::write(&path, "hunter2").unwrap();
        let check = |mode| {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            check_secret_file_permissions(&path, "auth.password_file")
        };
        for private in [0o600, 0o400, 0o700] {
            assert_eq!(check(private), None, "{private:o}");
        }
        for open in [0o601, 0o604, 0o610, 0o620, 0o640, 0o644, 0o666] {
            let warning = check(open).unwrap_or_else(|| panic!("no warning for {open:o}"));
            assert_eq!(
                warning,
                format!(
                    "auth.password_file {} is accessible to other users (mode {open:04o}); \
                     restrict it with chmod 600",
                    path.display()
                )
            );
        }
        // The mode of a link's target counts, not the link's own.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(check_secret_file_permissions(&link, "x").is_some());
        check(0o600);
        assert_eq!(check_secret_file_permissions(&link, "x"), None);

        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(check_secret_file_permissions(&path, "x"), None);
    }

    #[test]
    fn inline_warning_names_the_setting_and_where_it_is() {
        assert_eq!(
            inline_secret_warning("the config file", "mitm.ca_passphrase"),
            "mitm.ca_passphrase is set in clear text in the config file; prefer a separate file \
             that only its owner can read (mode 0600)"
        );
    }
}
