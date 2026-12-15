<?php
// SPDX-License-Identifier: GPL-2.0-or-later
// Dummy WordPress API for the WP-CLI adapter. The test runner supplies ABSPATH.
define('WP_CLI', true);
define('ABSPATH', $argv[1] . '/');
define('WP_DEBUG', true);
define('WP_DEBUG_DISPLAY', false);
define('DISALLOW_FILE_MODS', true);
class WP_CLI {
    static function line($x) { echo $x; }
    static function error($x) { throw new RuntimeException($x); }
}
function wp_json_encode($value) { return json_encode($value, JSON_THROW_ON_ERROR); }
function get_bloginfo($field) { return '6.0.0'; }
function force_ssl_admin() { return true; }
function get_plugins() { return ['example/example.php' => ['Version' => '1.2'],'MixedCase/Plugin.php' => ['Version'=>'1.0'],'unsupported name.php'=>['Version'=>'1.0']]; }
function get_mu_plugins() { return []; }
function get_dropins() { return []; }
function wp_get_themes() {
    return ['example' => new class { function get($field) { return '1.0'; } }];
}
require dirname(__DIR__) . '/adapters/wp-cli-inventory.php';
