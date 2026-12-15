<?php
// SPDX-License-Identifier: GPL-2.0-or-later
declare(strict_types=1);

function normalized(string $path): string {
    $path = str_replace('\\', '/', $path);
    return PHP_OS_FAMILY === 'Windows' ? strtolower($path) : $path;
}

function absoluteLocalPath(string $path): void {
    $p = normalized($path);
    $absolute = PHP_OS_FAMILY === 'Windows' ? (bool) preg_match('~^[a-z]:/~D', $p) : str_starts_with($p,'/');
    if (!$absolute || str_starts_with($p,'//') || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $p)) {
        throw new RuntimeException('absolute_local_path_required');
    }
}

function exactDirectory(string $path): string {
    $path = rtrim($path,'/\\');
    absoluteLocalPath($path);
    if (is_link($path)) { throw new RuntimeException('linked_path'); }
    if (!is_dir($path)) { throw new RuntimeException('directory_missing'); }
    $actual = realpath($path);
    if ($actual === false || normalized($actual) !== normalized($path)) { throw new RuntimeException('linked_path'); }
    if (dirname($actual) === $actual) { throw new RuntimeException('invalid_scope'); }
    return $actual;
}
