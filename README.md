# ONEsta WP SAFE Core

Check a local, offline WordPress copy for supported types of added, modified and deleted files using the WP SAFE Scanner. The core CLI requires PHP 8.2+ with PDO SQLite. Baseline approval is explicit. See [file integrity and recovery](docs/integrity.md).

The release was tested on Windows. Linux and macOS remain unverified. First run the offline comparison, review the result and authorize the exact run you examined.

```sh
php integrity.php run ABS_COPY ABS_PRIVATE_STATE
php integrity.php approve ABS_COPY ABS_PRIVATE_STATE RUN_ID
php integrity.php run ABS_COPY ABS_PRIVATE_STATE
```

Inspect a WordPress inventory on your own computer. WPSC reports configuration warnings, compares supplied file fingerprints, and matches installed component versions against rules you provide. It reads JSON and prints JSON. No account or service is required.

## Try the example

Use Python 3.10 or newer. Unpack the release and run these commands from its root.

```sh
python -I wpsc.py examples/inventory.json
python -I wpsc.py examples/inventory.json --rules examples/rules.json
```

The first command returns 3 for incomplete coverage. The second command reports a warning and exits with status 1. Its version interval is fictional. With no rules file, components appear as `not_assessed`. An empty optional fingerprint set is reported as `not_requested`.

To create an inventory for a WordPress installation you administer, see the [usage manual](docs/usage.md). The optional WP-CLI adapter reads local runtime metadata. Installed extensions run as part of a normal WordPress bootstrap. Use a private working directory outside the document root for inventories.

[Installation](docs/install.md) · [Japanese](README.ja.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

Licensed under GPL-2.0-or-later. See [LICENSE](LICENSE).

Do not bootstrap a WordPress installation suspected of compromise. The optional inventory adapter can execute locally installed MU plugins and drop-ins. Use the offline copy commands for that case.
