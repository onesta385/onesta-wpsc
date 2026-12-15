<?php
declare(strict_types=1);
// SPDX-License-Identifier: GPL-2.0-or-later
// Extracted from WP SAFE; see SOURCE.md.
namespace WPSC;

interface ScanStore {
    public function state(): ?array;
    public function save(array $state): void;
    public function file(string $path): ?array;
    public function observe(string $path, string $hash, string $run): void;
    public function missing(string $run, string $after, int $limit): array;
    public function emit(array $event, string $dedup): void;
}

final class Scanner {
    public const MAX_FILE = 16777216;
    public const MAX_CHUNK = 8388608;
    public const MAX_ENTRIES = 100000;
    private string $root;
    private ScanStore $store;
    public function __construct(string $root, ScanStore $store) {
        $resolved = realpath($root);
        if ($resolved === false || is_link(rtrim($root, '/\\'))) throw new \RuntimeException('scan_root');
        $this->root = rtrim($resolved, DIRECTORY_SEPARATOR); $this->store = $store;
    }
    public static function allowed(string $path, bool $directory = false): bool {
        if ($path === '' || strlen($path) > 512 || str_contains($path, '\\') || str_starts_with($path, '/') || preg_match('/[^a-zA-Z0-9_.\/-]/', $path)) return false;
        foreach (explode('/', strtolower($path)) as $part) {
            if ($part === '' || $part[0] === '.' || preg_match('/(?:secret|credential|backup|dump|wp-config)/', $part) || in_array($part, ['uploads', 'cache', 'upgrade', 'upgrade-temp-backup', 'node_modules', 'vendor'], true)) return false;
        }
        return $directory || (bool)preg_match('/\.(?:php|js|css|html|htm)$/iD', $path);
    }
    private function safe(string $path): ?string {
        $current = $this->root;
        foreach (explode('/', $path) as $part) { $current .= DIRECTORY_SEPARATOR . $part; if (is_link($current)) return null; }
        $resolved = realpath($current);
        return $resolved !== false && str_starts_with($resolved, $this->root . DIRECTORY_SEPARATOR) ? $resolved : null;
    }
    public function start(int $now): array {
        $old = $this->store->state();
        if ($old && !$old['complete']) return $old;
        $state = ['run' => bin2hex(random_bytes(16)), 'started' => $now, 'stack' => [['path' => '', 'offset' => 0]], 'phase' => 'walk', 'after' => '', 'entries' => 0, 'complete' => false, 'coverage' => true];
        $this->store->save($state); return $state;
    }
    private function coverage(array &$s, string $reason, int $now): void {
        $s['coverage'] = false;
        $this->store->emit(['kind' => 'coverage', 'time' => $now, 'reason' => $reason], $s['run'] . ':coverage:' . $reason);
    }
    /** Caller owns the exclusive scan lock. All filesystem I/O precedes DB writes, no open transaction. */
    public function tick(int $now, int $budget = 50): array {
        $s = $this->store->state() ?? $this->start($now);
        if ($s['complete']) return $s;
        $deadline = microtime(true) + 2; $bytes = 0; $budget = max(1, min(50, $budget));
        while ($budget-- > 0 && microtime(true) < $deadline && $bytes < self::MAX_CHUNK) {
            if ($s['phase'] === 'walk') {
                if (!$s['stack']) { $s['phase'] = 'missing'; continue; }
                $i = count($s['stack']) - 1; $frame = $s['stack'][$i];
                if ($frame['offset'] >= 10000 || $s['entries'] >= self::MAX_ENTRIES) {
                    $this->coverage($s, 'entry_limit', $now); array_pop($s['stack']); continue;
                }
                $dir = $frame['path'] === '' ? $this->root : $this->safe($frame['path']);
                try {
                    if (!$dir || !is_readable($dir)) throw new \RuntimeException('read');
                    $iterator = new \DirectoryIterator($dir);
                    $iterator->seek($frame['offset']);
                    if (!$iterator->valid()) { array_pop($s['stack']); continue; }
                    $name = $iterator->getFilename();
                } catch (\Throwable $e) { $this->coverage($s, 'unreadable', $now); array_pop($s['stack']); continue; }
                $s['stack'][$i]['offset']++; $s['entries']++;
                if ($name === '.' || $name === '..') continue;
                $path = ltrim($frame['path'] . '/' . $name, '/');
                if (!self::allowed($path, true)) continue;
                if (is_link($this->root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $path))) {
                    $this->store->emit(['kind'=>'audit','time'=>$now,'reason'=>'symlink_excluded'], $s['run'] . ':symlink');
                    continue;
                }
                $full = $this->safe($path);
                if (!$full) { $this->coverage($s, 'excluded_link_or_race', $now); continue; }
                if (is_dir($full)) {
                    if (self::allowed($path, true)) {
                        if (count($s['stack']) >= 32) $this->coverage($s, 'depth_limit', $now);
                        else $s['stack'][] = ['path' => $path, 'offset' => 0];
                    }
                    continue;
                }
                if (!self::allowed($path)) continue;
                clearstatcache(true, $full); $stat = @lstat($full);
                if (!$stat || ($stat['mode'] & 0170000) !== 0100000 || !is_readable($full)) { $this->coverage($s, 'unreadable', $now); continue; }
                if ($stat['size'] > self::MAX_FILE) { $this->coverage($s, 'file_limit', $now); continue; }
                // Defer this directory entry intact. A file over the normal
                // chunk budget is read alone, at most MAX_FILE, in 64 KiB buffers.
                if ($bytes > 0 && $bytes + $stat['size'] > self::MAX_CHUNK) {
                    $s['stack'][$i]['offset']--; $s['entries']--; break;
                }
                $stream = @fopen($full, 'rb');
                if (!$stream) { $this->coverage($s, 'unreadable', $now); continue; }
                $opened = fstat($stream);
                if (!$opened || $opened['ino'] !== $stat['ino'] || $opened['size'] !== $stat['size'] || ($opened['mode'] & 0170000) !== 0100000 || $this->safe($path) !== $full) {
                    fclose($stream); $this->coverage($s, 'file_race', $now); continue;
                }
                $hash = hash_init('sha256'); $read = 0;
                while (!feof($stream) && $read <= self::MAX_FILE) {
                    $chunk = @fread($stream, min(65536, self::MAX_FILE + 1 - $read));
                    if ($chunk === false || ($chunk === '' && !feof($stream))) break;
                    $read += strlen($chunk); hash_update($hash, $chunk);
                }
                $ended = fstat($stream); $eof = feof($stream); fclose($stream); $bytes += $read;
                clearstatcache(true, $full); $after = @lstat($full);
                if (!$eof || $read > self::MAX_FILE || !$ended || $opened['ino'] !== $ended['ino'] || $opened['size'] !== $ended['size'] || $opened['mtime'] !== $ended['mtime'] || $opened['ctime'] !== $ended['ctime'] || !$after || $after['ino'] !== $stat['ino'] || $after['size'] !== $stat['size'] || $after['mtime'] !== $stat['mtime'] || $this->safe($path) !== $full || ($after['mode'] & 0170000) !== 0100000) {
                    $this->coverage($s, 'file_race', $now); continue;
                }
                $digest = hash_final($hash); $old = $this->store->file($path);
                if ($old && $old['baseline'] !== $digest) $this->change($s, $path, $old['baseline'] === '' ? 'added' : 'modified', $digest, $now);
                elseif (!$old) $this->change($s, $path, 'added', $digest, $now);
                $this->store->observe($path, $digest, $s['run']);
            } else {
                $rows = $this->store->missing($s['run'], $s['after'], 1);
                if (!$rows) { $s['complete'] = true; $s['finished'] = $now; break; }
                $row = $rows[0]; $s['after'] = $row['path'];
                // A directory changed during traversal: never call an existing/unreadable/link file deleted.
                $full = $this->root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $row['path']);
                if (file_exists($full) || is_link($full) || $this->hasUnsafeParent($row['path'])) $this->coverage($s, 'inventory_race', $now);
                else $this->change($s, $row['path'], 'deleted', '', $now);
            }
        }
        $s['last_scan_at'] = $now;
        $this->store->save($s); return $s;
    }
    private function hasUnsafeParent(string $path): bool {
        $parts = explode('/', $path); array_pop($parts); $current = $this->root;
        foreach ($parts as $part) { $current .= DIRECTORY_SEPARATOR . $part; if (is_link($current) || (file_exists($current) && !is_readable($current))) return true; }
        return false;
    }
    private function change(array $s, string $path, string $change, string $hash, int $now): void {
        $ref = hash('sha256', $path);
        $area = str_starts_with($path, 'wp-content/plugins/') ? 'plugin' : (str_starts_with($path, 'wp-content/themes/') ? 'theme' : (str_starts_with($path, 'wp-admin/') || str_starts_with($path, 'wp-includes/') ? 'core' : 'other'));
        $safePath = self::allowed($path) && !preg_match('/(?:user|customer|private|token|email|password|[0-9]{6})/i', $path) && preg_match('/^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/D', $path) ? $path : null;
        $full = $hash !== '' ? $this->safe($path) : null;
        $size = $full !== null ? @filesize($full) : false;
        $file = ['area'=>$area, 'relativePath'=>$safePath, 'sha256'=>$hash !== '' ? $hash : null, 'size'=>is_int($size) ? $size : null, 'reason'=>'content_changed'];
        $this->store->emit(['kind' => 'integrity', 'time' => $now, 'change' => $change, 'file_ref' => $ref, 'file'=>$file], $s['run'] . ':' . $ref . ':' . $change . ':' . $hash);
    }
}
