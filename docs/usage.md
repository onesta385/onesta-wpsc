# Read an inventory

To use a fixture, start with `examples/inventory.json`. To collect runtime metadata, run the command below from a WordPress directory that you administer. Replace both paths with local absolute paths. Pick a **new private file** outside the web root. The shell redirection overwrites an existing file.

```sh
wp eval-file /absolute/path/to/adapters/wp-cli-inventory.php > /private/path/inventory.json
python -I wpsc.py /private/path/inventory.json
```

On Windows PowerShell 7, use UTF-8 for redirected output. Ensure WP-CLI startup notices are kept out of the JSON. The exporter reads WordPress and PHP versions, entries returned by get_plugins and wp_get_themes, and three configuration flags. The inventory lists installed components irrespective of activation. Other sites' runtime configuration, host policies and actual TLS delivery are outside this inventory. WP-CLI starts the local WordPress runtime and its normal bootstrap hooks. Use the JSON-only path when bootstrap is inappropriate.

| Field | Meaning |
| --- | --- |
| schema | Integer 1 |
| components | Map of component identifiers to version strings. WordPress uses wordpress; php_cli identifies CLI PHP, which can differ from web PHP. MU plugins and drop-ins are recorded separately. Plugin keys include the relative main file and theme keys use the stylesheet slug. |
| flags | Optional entries inside this required object. debug_display means WP debug mode plus display enabled. force_ssl_admin reads the WordPress SSL administration flag. file_editor_disabled examines DISALLOW_FILE_EDIT and DISALLOW_FILE_MODS. Omitted or null settings return unknown. |
| fingerprints | Map a logical identifier to expected and observed lowercase SHA-256 digests. Use a trusted reference for expected and an independently obtained measurement for observed. Null denotes missing evidence. The exporter leaves this map empty. |

Use one JSON object per document, UTF-8, maximum 1 MiB. Duplicate keys and unexpected schema fields are rejected. Labels use ASCII letters, digits, dot, dash, underscore and slash. Avoid identifiers that contain private names. The program reads the files named on its command line. It never opens paths inside a snapshot.

## Version rules

Run `python -I wpsc.py inventory.json --rules rules.json`. Each rule in schema 1 needs id, component, from_inclusive and until_exclusive. The upper bound is excluded. Versions must have two to four numeric parts without leading zeroes with at most six digits per part. Trailing zeros compare equally. Prereleases, missing components and unsupported versions yield unknown. Use the exact plugin main-file or theme key in the inventory. Choose and review guidance from the component maintainer, verify the interval and keep its origin and review date with your own rules. No live advisory feed is bundled. A matching interval alone does not establish exploitability.

## Reading the result

warning means a setting needs review, fingerprints differ, or a version falls in the supplied range. pass only applies to the stated configuration check or digest comparison. outside_range applies to one supplied interval. unknown means the available evidence cannot answer the check. not_assessed means there was no rule for a listed component. The optional empty fingerprint collection is not_requested. Rules for components outside the provided inventory are not_listed; these and unrequested optional comparisons are counted separately under not_applicable. A requested check with missing evidence remains unknown. Exit 0 requires evaluated checks with no warnings or unknown/unassessed items. Exit 1 means warnings (the summary also counts incomplete checks), exit 2 means invalid or unreadable input, and exit 3 means incomplete evidence without warnings. Preserve the JSON alongside the review decision in your own private records.

A component absent from the submitted inventory yields not_listed. It may be outside inventory coverage. Optional boolean from_included and until_included override the default closed/open endpoints. Optional source and reviewed are short source labels and dates using letters, digits, dot, dash or underscore. Each matched rule includes its component and provenance; coverage of a single rule does not imply comprehensive advisory coverage. Invalid input returns a category without echoing the input. UTF-8 with or without BOM is supported.
