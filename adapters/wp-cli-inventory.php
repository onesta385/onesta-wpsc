<?php
/**
 * WordPress bootstrap runs local plugins, MU plugins and drop-ins. Use a trusted copy only.
 * Run with wp eval-file in a WordPress installation that you administer.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
if (!defined('WP_CLI') || !WP_CLI || !defined('ABSPATH')) {
    return;
}

require_once ABSPATH . 'wp-admin/includes/plugin.php';

$version = static function ($value) {
    $value = (string) $value;
    return preg_match('/^(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){1,3}$/D', $value) ? $value : 'unknown';
};
$valid_key = static function ($key) {
    return strlen($key) <= 120
        && preg_match('#^[A-Za-z0-9][A-Za-z0-9._/-]*$#D', $key)
        && !preg_match('#(?:^|/)(?:\.{1,2}|)(?:/|$)#', $key);
};
$components = [
    'wordpress' => $version(get_bloginfo('version')),
    'php_cli' => PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION.'.'.PHP_RELEASE_VERSION,
];
foreach (get_plugins() as $file => $metadata) {
    $key = 'plugin/' . $file;
    if (!$valid_key($key)) {
        $components['uninspected/' . hash('sha256',$key)] = 'unknown';
        continue;
    }
    $components[$key] = $version($metadata['Version'] ?? '');
}
foreach (wp_get_themes() as $slug => $theme) {
    $key = 'theme/' . $slug;
    if (!$valid_key($key)) {
        $components['uninspected/' . hash('sha256',$key)] = 'unknown';
        continue;
    }
    $components[$key] = $version($theme->get('Version'));
}
foreach (['mu' => 'get_mu_plugins', 'dropin' => 'get_dropins'] as $kind => $accessor) {
    foreach ($accessor() as $file => $metadata) {
        $key=$kind . '/' . $file;
        if ($valid_key($key)) { $components[$key]=$version($metadata['Version'] ?? ''); }
        else { $components['uninspected/' . hash('sha256',$key)]='unknown'; }
    }
}
ksort($components);
$flags = [
    'debug_display' => defined('WP_DEBUG') && WP_DEBUG
        && (!defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY),
    'force_ssl_admin' => (bool) force_ssl_admin(),
    'file_editor_disabled' => (defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT)
        || (defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS),
];
WP_CLI::line(wp_json_encode([
    'schema' => 1,
    'components' => $components,
    'flags' => $flags,
    'fingerprints' => (object) [],
]));
