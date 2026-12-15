<?php
declare(strict_types=1);
// SPDX-License-Identifier: GPL-2.0-or-later
// Extracted from WP SAFE; see SOURCE.md.
namespace WPSC;

interface UploadStore {
    public function uploadState(): ?array;
    public function saveUploadState(array $state): void;
    public function uploadFile(string $path): ?array;
    public function uploadObserve(string $path, string $hash, int $size, string $run): void;
    public function uploadMissing(string $run, string $after): ?array;
    public function uploadRemove(string $path): void;
    public function emit(array $event, string $dedup): void;
}

/** Separate resumable budget for executable files in the standard uploads tree. */
final class UploadScanner {
    private string $root;
    private UploadStore $store;
    public function __construct(string $root, UploadStore $store) {
        $resolved = realpath($root);
        if (!$resolved || is_link(rtrim($root, '/\\'))) throw new \RuntimeException('scan_root');
        $this->root = rtrim($resolved, DIRECTORY_SEPARATOR);
        $this->store = $store;
    }
    private function safe(string $path): ?string {
        $cur = $this->root;
        foreach (explode('/', $path) as $segment) {
            $cur .= DIRECTORY_SEPARATOR . $segment;
            if (is_link($cur)) return null;
        }
        $resolved = realpath($cur);
        return $resolved !== false && str_starts_with($resolved, $this->root . DIRECTORY_SEPARATOR) ? $resolved : null;
    }
    private static function pathAllowed(string $path): bool {
        if (strlen($path) > 512 || !preg_match('/^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/D', $path)) return false;
        return true;
    }
    private static function executable(string $path): bool {
        return (bool)preg_match('/\.(?:php[0-9]*|phtml|pht|phar|phps|shtml|cgi|pl|py|asp|aspx|jsp)$/iD', $path);
    }
    private function coverage(array &$s, string $reason, int $now): void {
        $s['coverage'] = false;
        $s['deletions_safe'] = false;
        $this->store->emit(['kind'=>'coverage', 'time'=>$now, 'reason'=>$reason], $s['run'].':'.$reason);
    }
    private static function secretName(string $path): bool {
        return (bool)preg_match('/secret|credential|backup|dump|wp-config/i', $path);
    }
    private function nameSkipped(array &$s, string $path, int $now): void {
        // Keep the limitation visible, without repeating it on every hourly run.
        $s['coverage'] = false;
        $this->store->emit(['kind'=>'coverage','time'=>$now,'reason'=>'uploads_name_skipped'], 'uploads-name:'.hash('sha256',$path));
    }
    public function start(int $now): array {
        $old = $this->store->uploadState();
        if ($old && !$old['complete']) return $old;
        $s = ['run'=>bin2hex(random_bytes(16)), 'stack'=>[['path'=>'wp-content/uploads','offset'=>0]], 'phase'=>'walk', 'after'=>'', 'entries'=>0, 'complete'=>false, 'coverage'=>true, 'deletions_safe'=>true, 'started'=>$now];
        $this->store->saveUploadState($s); return $s;
    }
    public function tick(int $now, int $budget = 50): array {
        $s = $this->store->uploadState() ?? $this->start($now);
        if ($s['complete']) return $s;
        $deadline = microtime(true)+2; $bytes = 0; $budget = max(1, min(50,$budget));
        while ($budget-- > 0 && microtime(true) < $deadline && $bytes < Scanner::MAX_CHUNK) {
            if ($s['phase'] === 'walk') {
                if (!$s['stack']) { $s['phase']='missing'; continue; }
                $i=count($s['stack'])-1; $frame=$s['stack'][$i];
                if ($frame['offset'] >= 10000 || $s['entries'] >= Scanner::MAX_ENTRIES) { $this->coverage($s,'uploads_entry_limit',$now); array_pop($s['stack']); continue; }
                $dir=$this->safe($frame['path']);
                try {
                    if (!$dir || !is_dir($dir) || !is_readable($dir)) throw new \RuntimeException('unreadable');
                    $it=new \DirectoryIterator($dir); $it->seek($frame['offset']);
                    if (!$it->valid()) { array_pop($s['stack']); continue; }
                    $name=$it->getFilename();
                } catch (\Throwable $e) { $this->coverage($s,'uploads_unreadable',$now); array_pop($s['stack']); continue; }
                $s['stack'][$i]['offset']++; $s['entries']++;
                if ($name === '.' || $name === '..') continue;
                $path=$frame['path'].'/'.$name;
                $raw=$this->root.DIRECTORY_SEPARATOR.str_replace('/', DIRECTORY_SEPARATOR,$path);
                if (!self::pathAllowed($path)) {
                    if (is_dir($raw) || self::executable($path)) $this->coverage($s,'uploads_unreadable',$now);
                    continue;
                }
                if (is_link($raw)) { $this->store->emit(['kind'=>'audit','time'=>$now,'reason'=>'symlink_excluded'],$s['run'].':symlink'); continue; }
                $full=$this->safe($path);
                if (!$full) { $this->coverage($s,'uploads_unreadable',$now); continue; }
                // Do not read secret contents, but never silently certify skipped executable files/directories.
                if (self::secretName($path)) {
                    if (is_dir($full) || self::executable($path)) $this->nameSkipped($s,$path,$now);
                    if (is_dir($full)) {
                        if (count($s['stack']) >= 32) $this->coverage($s,'uploads_depth_limit',$now);
                        else $s['stack'][]=['path'=>$path,'offset'=>0];
                        continue;
                    }
                    if (self::executable($path) && is_file($full)) {
                        clearstatcache(true,$full);
                        $meta=@lstat($full);
                        if ($meta && ($meta['mode'] & 0170000) === 0100000) {
                            $fingerprint=hash('sha256',implode(':',[$meta['size'],$meta['mtime'],$meta['ctime']]));
                            $old=$this->store->uploadFile($path);
                            if (!$old || $old['hash'] !== $fingerprint) $this->change($s,$path,$old ? 'modified' : 'added','',null,$now);
                            $this->store->uploadObserve($path,$fingerprint,(int)$meta['size'],$s['run']);
                        } else $this->coverage($s,'uploads_unreadable',$now);
                    }
                    continue;
                }
                if (is_dir($full)) {
                    if (count($s['stack']) >= 32) $this->coverage($s,'uploads_depth_limit',$now);
                    else $s['stack'][]=['path'=>$path,'offset'=>0];
                    continue;
                }
                if (!self::executable($path)) continue;
                clearstatcache(true,$full); $before=@lstat($full);
                if (!$before || ($before['mode'] & 0170000) !== 0100000 || !is_readable($full)) { $this->coverage($s,'uploads_unreadable',$now); continue; }
                if ($before['size'] > Scanner::MAX_FILE) { $this->coverage($s,'uploads_file_limit',$now); continue; }
                if ($bytes > 0 && $bytes+$before['size'] > Scanner::MAX_CHUNK) { $s['stack'][$i]['offset']--; $s['entries']--; break; }
                $stream=@fopen($full,'rb');
                if (!$stream) { $this->coverage($s,'uploads_unreadable',$now); continue; }
                $opened=fstat($stream); $ctx=hash_init('sha256'); $read=0; $failed=false;
                while (!feof($stream) && $read <= Scanner::MAX_FILE) {
                    $part=@fread($stream,min(65536,Scanner::MAX_FILE+1-$read));
                    if ($part === false || ($part === '' && !feof($stream))) { $failed=true; break; }
                    $read+=strlen($part); hash_update($ctx,$part);
                }
                $ended=fstat($stream); $eof=feof($stream); fclose($stream); $bytes+=$read;
                clearstatcache(true,$full); $after=@lstat($full);
                if ($failed || !$eof || !$opened || !$ended || !$after || $read > Scanner::MAX_FILE || ($opened['mode'] & 0170000) !== 0100000 || ($after['mode'] & 0170000) !== 0100000 || $opened['ino'] !== $before['ino'] || $ended['ino'] !== $before['ino'] || $after['ino'] !== $before['ino'] || $opened['size'] !== $before['size'] || $ended['size'] !== $before['size'] || $after['size'] !== $before['size'] || $ended['mtime'] !== $before['mtime'] || $after['mtime'] !== $before['mtime'] || $ended['ctime'] !== $before['ctime'] || $after['ctime'] !== $before['ctime'] || $read !== $before['size'] || $this->safe($path) !== $full) { $this->coverage($s,'uploads_unreadable',$now); continue; }
                $hash=hash_final($ctx); $old=$this->store->uploadFile($path);
                if (!$old || $old['hash'] !== $hash) $this->change($s,$path,$old ? 'modified' : 'added',$hash,(int)$before['size'],$now);
                $this->store->uploadObserve($path,$hash,(int)$before['size'],$s['run']);
            } else {
                if (!($s['deletions_safe'] ?? $s['coverage'])) { $s['complete']=true; $s['finished']=$now; break; }
                $row=$this->store->uploadMissing($s['run'],$s['after']);
                if (!$row) { $s['complete']=true; $s['finished']=$now; break; }
                $path=$row['path']; $s['after']=$path; $raw=$this->root.DIRECTORY_SEPARATOR.str_replace('/',DIRECTORY_SEPARATOR,$path);
                // Sensitive subtrees are enumerated; actual failures still suppress deletions.
                if (file_exists($raw) || is_link($raw)) { $this->coverage($s,'uploads_unreadable',$now); continue; }
                $parts=explode('/',$path); array_pop($parts); $cur=$this->root; $unsafe=false;
                foreach ($parts as $part) { $cur.=DIRECTORY_SEPARATOR.$part; if (is_link($cur) || (file_exists($cur) && !is_readable($cur))) { $unsafe=true; break; } }
                if ($unsafe) { $this->coverage($s,'uploads_unreadable',$now); continue; }
                $this->change($s,$path,'deleted','',null,$now);
                $this->store->uploadRemove($path);
            }
        }
        $s['last_scan_at']=$now; $this->store->saveUploadState($s); return $s;
    }
    private function change(array $s, string $path, string $change, string $hash, ?int $size, int $now): void {
        $ref=hash('sha256',$path);
        $file=['area'=>'uploads','relativePath'=>null,'sha256'=>$hash ?: null,'size'=>$size,'reason'=>'executable_upload'];
        $this->store->emit(['kind'=>'integrity','time'=>$now,'change'=>$change,'file_ref'=>$ref,'file'=>$file],$s['run'].':'.$ref.':'.$change.':'.$hash);
    }
}
