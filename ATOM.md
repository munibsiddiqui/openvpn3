# AtomSDK fork of OpenVPN 3 Core

This is the [OpenVPN 3 Core library](https://github.com/OpenVPN/openvpn3)
with the small set of changes used by AtomSDK. Upstream `master` and the
`release/*` tags are mirrored unchanged; AtomSDK's changes live only on
`atom/*` branches.

## Branches and tags

| Ref | Meaning |
|---|---|
| `atom/<version>` | Upstream tag `release/<version>` plus the commits below |
| `release/<version>-atom.<n>` | Released state of `atom/<version>`, consumed by AtomSDK |

## Changes on top of upstream

1. **Use OpenSSL 3.x+ API for setting tls groups**: a cherry-pick of upstream
   commit `65ebbbf0` (in `master`, not yet in a release). Passes `tls-groups`
   to `SSL_CTX_set1_groups_list`, so OpenSSL 3.5+ groups such as the
   post-quantum hybrid `X25519MLKEM768` can be used. Drop it once an upstream
   release contains it.
2. **Add XOR scramble obfuscation support**: client support for the
   `scramble` directive (`xormask`, `xorptrpos`, `reverse`, `obfuscate`).
3. **Log the negotiated key exchange group**: the SSL handshake log line
   ends with `group: <name>` (OpenSSL 3.2+), so a connection shows whether
   it used `X25519MLKEM768` or `X25519`.

## Updating to a new upstream release

```sh
git fetch upstream --tags
git switch -c atom/<new> release/<new>
git cherry-pick <commits from the previous atom/ branch>   # skip ones upstream now has
git tag -a release/<new>-atom.1 -m "OpenVPN 3 <new> for AtomSDK"
git push origin atom/<new> release/<new>-atom.1
```

## License

Same as upstream: AGPLv3 or MPL-2.0, see [LICENSE.md](LICENSE.md).
