# strongswan-xauth-fortitoken

An experimental Linux client plugin for strongSwan IKEv1 XAuth. Use the
same saved password as `xauth-generic`. When the
gateway requests a separate token, enter the six-digit code shown in the
FortiToken app. The plugin never needs a TOTP seed.

**Status** — Tested against one FortiGate with strongSwan 6.0.4 on Ubuntu
26.04 LTS. IKEv1 Aggressive Mode with a pre-shared key, a saved XAuth
password and a separate FortiToken prompt established a CHILD_SA. Ping and
direct DNS queries succeeded through the tunnel. Automatic DNS registration
failed on the test host.

This is an unofficial project for existing IKEv1 deployments.
It does not implement IKEv2, SSL VPN,
push approval or a combined password-plus-code field.

## Build and test

Use a configured strongSwan source tree matching the installed daemon,
including the distribution patches and ABI options. The plugin uses internal
headers. Rebuild and test after upgrades. On Ubuntu with source repositories
enabled, an example starting in this checkout is

```sh
src=$(mktemp -d)
version=$(dpkg-query -W -f='${Version}' libstrongswan)
(cd "$src" && apt-get source "strongswan=$version")
swan=$(find "$src" -maxdepth 1 -type d -name 'strongswan-*' -print -quit)
(cd "$swan" && ./configure --disable-defaults --enable-ikev1 --enable-ikev2 \
    --enable-mediation --enable-xauth-generic)
make -B check SWAN="$swan"
```

The configure step prepares the source tree without installing strongSwan.
The build requires GNU Make, a C11 compiler, and the installed libstrongswan
and libcharon libraries under `/usr/lib/ipsec` (override `IPSECDIR` if needed).
Run tests as an ordinary user. The test loads the shared object into a
separate libcharon instance, uses an in-memory credential set and real
configuration payloads, and substitutes a pipe for the password agent.
It does not start a VPN.

## Enable on a test host

Review the code first. The shared object runs inside the privileged daemon.
These paths assume Ubuntu with modular loading enabled. Install only on a
host where the following files do not already exist.

```sh
sudo install -m 0644 libstrongswan-xauth-fortitoken.so /usr/lib/ipsec/plugins/
sudo install -m 0644 xauth-fortitoken.conf /etc/strongswan.d/charon/
```

In the desired IKEv1 connection in swanctl.conf, keep the working gateway,
first authentication round, peer verification and traffic selectors. Replace
only the local XAuth round. Use your actual login in place of `alice`.

```conf
local_xauth {
    round = 1
    auth = xauth-fortitoken:stored
    xauth_id = alice
}
```

Keep the first local round at `round = 0`. Use manual initiation and verify
the gateway's IKE identity. The gateway decides whether to require a second
factor. The plugin cannot enforce MFA if the gateway accepts a password alone.

### Why `:stored` is required

The [strongSwan XAuth manager](https://github.com/strongswan/strongswan/blob/6.0.4/src/libcharon/sa/xauth/xauth_manager.c#L107-L150)
splits the backend name from the profile and passes the profile to the
plugin. The plugin defines what `stored` means. It uses the credential
manager for the password and prompts separately for the OTP.

With `auth = xauth`, strongSwan may try several backends. If it tries this
plugin, the plugin receives the same empty profile (`NULL`) as it would with
`auth = xauth-fortitoken`. Requiring `:stored` lets the plugin decline both
cases so it only handles connections that explicitly opt in.

**Upgrading** — The only supported method is `xauth-fortitoken:stored`.
If you used `:interactive`, configure and verify the saved credential before
switching to `:stored`. The old profile and unqualified method are rejected.

### Saved passwords

If `xauth-generic` already uses the right password, reuse that credential.
The stored profile uses the same `SHARED_EAP` lookup with the XAuth ID and
the gateway's IKE ID. No extra plugin is required. If the lookup fails, the
request fails without prompting. The OTP always comes from the agent.

Otherwise, add a top-level [XAuth secret](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html)
to the existing swanctl configuration, for example in a root-only included
file (mode 0600). Replace the placeholder locally. Keep the IKE pre-shared
key separate and never save an OTP here.

```conf
secrets {
    xauth-example {
        id = alice
        secret = "REPLACE_LOCALLY"
    }
}
```

**Shared logins across gateways.** The credential store is shared with
other EAP and XAuth connections. A section name does not scope a password
to a connection. With different passwords for the same login, replace
`id = alice` with `id-1 = alice` and `id-2 = @vpn.example.org` in each
entry, using the respective verified IKE identity and type. The IKE ID
can differ from the gateway hostname. A matching gateway takes priority,
but either owner alone can still match. These IDs do not enforce isolation.
Do not initiate a connection if the credential match is uncertain.
Load credentials from the complete configuration to avoid unloading
unrelated credentials.

Loading a new plugin requires restarting charon. **A restart interrupts all
VPNs on that daemon.** In a maintenance window on a system using charon-systemd,
run `sudo systemctl restart strongswan` and check `sudo swanctl --stats`
for `xauth-fortitoken`. To revert, restore the previous XAuth round and secrets,
remove only the two files installed above and restart the service again.

## Connect

Use a trusted single-user machine. Prompts go to the system password agents,
which are shared across sessions. They are not tied to the initiating terminal.
Only answer expected prompts for a connection you just initiated. If needed,
start an agent in a separate trusted terminal first and stop it with Ctrl-C
after connecting. This agent can also show unrelated system requests.

```sh
sudo systemd-tty-ask-password-agent --watch
```

In another terminal, substitute your actual CHILD_SA name.

```sh
sudo swanctl --initiate --child example-net --timeout 90
sudo swanctl --list-sas
```

The plugin calls `systemd-ask-password --no-tty`. The agent displays
`VPN: FortiToken (6 digits)` and accepts the current code. The live test
used a separate local agent that replied via `systemd-reply-password`.
The terminal agent above is an alternative. A desktop session can also
run its own agent. This repository ships no agent or GUI.

The OTP request expires after 30 seconds even with `swanctl --timeout 90`. A prompt
blocks one charon worker. GNU coreutils `/usr/bin/timeout` supervises the
helper with a 35-second limit and a two-second kill grace period. The plugin
allows one active conversation per daemon until charon destroys the XAuth
method. A stalled exchange can prevent other FortiToken connections during
that time. Reauthentication needs a person present. The plugin clears its own
input buffer after copying the response into the strongSwan payload. Avoid
sensitive daemon logging, core dumps and publishing raw traces.

## Supported XAuth requests

1. A username and password request with generic or absent XAuth type.
   The password field must be empty or labeled Password.
2. A separate passcode request or a second password field marked by type 2
   or a token label in the field or XAuth message. Recognized labels include
   OTP, TOTP, Token, Token Code, FortiToken and FortiToken Code, ignoring
   case and trailing spaces or colons. The second request must omit the username.

The plugin rejects extra rounds, unrecognized second prompts, CHAP,
challenge-response attributes, empty answers and invalid codes. Passwords
are limited to 1024 bytes. A rejected request produces no credentials.
The daemon handles final XAuth status. If your device uses a different
flow, report only sanitized attribute names, order and
non-sensitive prompt labels. Never include passwords, codes, keys or packet dumps.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE). The plugin uses the
[strongSwan XAuth API](https://github.com/strongswan/strongswan/tree/6.0.4/src/libcharon/sa/xauth)
and [systemd-ask-password](https://www.freedesktop.org/software/systemd/man/latest/systemd-ask-password.html).
