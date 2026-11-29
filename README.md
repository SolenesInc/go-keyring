# go-keyring

SolenesInc's fork of [zalando/go-keyring](https://github.com/zalando/go-keyring), cut down to what attn uses: `Set`, `Get` and `Delete` of one secret, on macOS and Linux.

- macOS: the login Keychain, through `/usr/bin/security`. `Set` sends the secret on stdin (`security -i`), never as an argument.
- Linux: a Secret Service on the session bus, such as GNOME Keyring or KeePassXC, through `github.com/godbus/dbus/v5`. It uses the collection named `login`, or else the `default` alias.
- Every other platform returns `ErrUnsupportedPlatform`.

This fork keeps no compatibility with upstream.

```go
import "github.com/SolenesInc/go-keyring"

err := keyring.Set("service", "user", "secret")
secret, err := keyring.Get("service", "user")
err = keyring.Delete("service", "user")
```

## Tests

The Linux tests need a Secret Service. Run them against a private GNOME Keyring, never your own:

```sh
tmp=$(mktemp -d) && mkdir -m 700 "$tmp/run" "$tmp/data"
XDG_RUNTIME_DIR="$tmp/run" XDG_DATA_HOME="$tmp/data" dbus-run-session -- sh -c '
  printf testpass | gnome-keyring-daemon --foreground --unlock --components=secrets & k=$!
  gdbus wait --session org.freedesktop.secrets && go test ./...; s=$?; kill $k; exit $s'
```

## License

MIT, as upstream. See [LICENSE](LICENSE).
