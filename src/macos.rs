use anyhow::{ensure, Context, Result};
use std::process::{Command, Output};

pub(crate) fn read_tool(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program).args(args).env("LC_ALL", "C").output()
        .with_context(|| format!("could not run {program}"))?;
    checked_output(program, output)
}

fn checked_output(program: &str, output: Output) -> Result<String> {
    let stdout = String::from_utf8(output.stdout).context("macOS tool returned non-UTF-8 output")?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(output.status.success() && !stdout.lines().any(|line| line.trim_start().starts_with("** Error:")),
        "{program} failed ({}): {} {}", output.status, stdout.trim(), stderr.trim());
    Ok(stdout)
}

fn authorize(script: &str, args: &[&str]) -> Result<String> {
    let mut command = format!("LC_ALL=C /bin/sh -c {} sh", crate::shell_quote(script));
    for arg in args {
        command.push(' ');
        command.push_str(&crate::shell_quote(arg));
    }
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e", "do shell script (item 1 of argv) with administrator privileges", "-e", "end run", "--", &command])
        .output().context("could not request macOS administrator authorization")?;
    checked_output("macOS administrator operation", output)
}

pub(crate) fn write_system_hosts(expected: &str, replacement: &str) -> Result<String> {
    let script = r#"set -eu
file=/private/etc/hosts
[ -f "$file" ] && [ ! -L "$file" ] || exit 1
umask 077
tmpdir=$(/usr/bin/mktemp -d /private/etc/.xget-hosts.XXXXXXXX)
trap '/bin/rm -f "$tmpdir/hosts"; /bin/rmdir "$tmpdir"' EXIT
/bin/cp -p "$file" "$tmpdir/hosts"
printf '%s' "$2" > "$tmpdir/hosts"
if ! printf '%s' "$1" | /usr/bin/cmp -s - "$file"; then
    printf '%s\n' 'System hosts changed externally; please retry' >&2
    exit 1
fi
/bin/mv -f "$tmpdir/hosts" "$file"
/usr/bin/dscacheutil -flushcache 2>&1 || printf '%s\n' 'dscacheutil failed'
/usr/bin/killall -HUP mDNSResponder 2>&1 || printf '%s\n' 'mDNSResponder reload failed'
"#;
    authorize(script, &[expected, replacement])
}

pub(crate) fn change_system_ca(pem: &str, removal: Option<(&str, bool, bool)>) -> Result<String> {
    let script = r#"set -eu
umask 077
cert=$(/usr/bin/mktemp /private/var/tmp/xget-ca.XXXXXXXX)
trap '/bin/rm -f "$cert"' EXIT
printf '%s' "$1" > "$cert"
if [ -z "$2" ]; then
    /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$cert"
else
    if [ "$3" = yes ]; then
        /usr/bin/security remove-trusted-cert -d "$cert"
    fi
    if [ "$4" = yes ]; then
        /usr/bin/security delete-certificate -Z "$2" /Library/Keychains/System.keychain
    fi
fi
"#;
    let (hash, trusted, delete) = removal.unwrap_or(("", false, false));
    authorize(script, &[pem, hash, if trusted { "yes" } else { "no" }, if delete { "yes" } else { "no" }])
}

pub(crate) enum PacOperation<'a> {
    Url(&'a str),
    Enabled(bool),
}

pub(crate) fn change_pac(scope: &str, service: &str, expected: &str, action: PacOperation<'_>) -> Result<()> {
    let (flag, value) = match action {
        PacOperation::Url(url) => ("-setautoproxyurl", url),
        PacOperation::Enabled(on) => ("-setautoproxystate", if on { "on" } else { "off" }),
    };
    // Recheck after the authorization prompt, not before it.
    let script = r#"set -eu
scope=$(/usr/sbin/networksetup -getcurrentlocation)
state=$(/usr/sbin/networksetup -getautoproxyurl "$2")
if [ "$scope" != "$1" ] || [ "$state" != "$3" ]; then
    printf '%s\n' 'Network location or PAC changed externally' >&2
    exit 1
fi
exec /usr/sbin/networksetup "$4" "$2" "$5"
"#;
    let args = [scope, service, expected.trim_end_matches('\n'), flag, value];
    let mut direct = vec!["-c", script, "sh"];
    direct.extend(args);
    match read_tool("/bin/sh", &direct) {
        Ok(_) => Ok(()),
        Err(error) => {
            let detail = format!("{error:#}").to_ascii_lowercase();
            if ["permission", "privilege", "authoriz", "administrator", "not permitted"]
                .iter().any(|word| detail.contains(word)) {
                authorize(script, &args).map(|_| ())
            } else {
                Err(error)
            }
        }
    }
}
