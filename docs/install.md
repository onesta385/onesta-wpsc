# Installation

For the primary integrity check, install PHP 8.2+ with PDO SQLite. Run the core directly from the extracted directory. Follow [the offline copy and state setup](integrity.md). Python is optional unless you run the supplementary report or the test suite.

Extract the release into a new local directory outside your web root. Use Python 3.10+ and its standard library. The report command requires no administrator rights, dependencies, WordPress credentials, network connection or background service. On Windows, use `py -3` in place of `python` if that is your Python launcher.

1. In the extracted directory, run `python -I wpsc.py examples/inventory.json`. Inspect the JSON and confirm the process exits with 3 because the example has no supplied version rules.
2. Run `python -I wpsc.py examples/inventory.json --rules examples/rules.json`. The fictional version rule produces status 1.
3. Run `python -I -B -m unittest discover -s tests -v`. The WP adapter test additionally needs PHP CLI on PATH. A skipped adapter test means the adapter was not checked.

For the optional exporter, use WP-CLI and PHP 8.2+ in a WordPress installation you maintain. The adapter is a WP-CLI script. Keep it outside the plugin and web directories. Installing the report command creates no tables, REST routes, jobs or options. To move between versions, unpack the next version into its own folder and repeat the example tests. Keep inventories separate from either folder.
