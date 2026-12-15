<?php
// SPDX-License-Identifier: GPL-2.0-or-later
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { return; }
require __DIR__ . '/core/Scanner.php';
require __DIR__ . '/core/Uploads.php';
require __DIR__ . '/core/LocalStore.php';

require __DIR__ . '/core/LocalPath.php';

function lockFile(string $p) {
    if (is_link($p) || (file_exists($p) && (!is_file($p) || normalized((string)realpath($p)) !== normalized($p)))) {
        throw new RuntimeException('unsafe_lock');
    }
    $fd = fopen($p, 'c+b');
    if (!$fd || !flock($fd, LOCK_EX | LOCK_NB)) { throw new RuntimeException('busy'); }
    return $fd;
}
// Inspect the next directory entry before each bounded upstream tick. The input must be a stationary offline copy.
function tickOnce(WPSC\Scanner $scanner, WPSC\LocalStore $store, string $root): array {
    $state = $store->state();
    if ($state['phase'] === 'walk' && $state['stack']) {
        $i = count($state['stack']) - 1;
        $frame = $state['stack'][$i];
        $rel = $frame['path'];
        $store->context=$rel === '' ? '.' : $rel;
        if ($rel !== '' && !WPSC\Scanner::allowed($rel,true)) { throw new RuntimeException('invalid_checkpoint'); }
        $dir = $rel === '' ? $root : $root . DIRECTORY_SEPARATOR . str_replace('/',DIRECTORY_SEPARATOR,$rel);
        if (!is_dir($dir) || is_link($dir) || normalized((string)realpath($dir)) !== normalized($dir)) {
            $state['coverage'] = false;
            array_pop($state['stack']);
            $store->emit(['kind'=>'coverage','reason'=>'directory_changed'],$state['run'].':changed');
            $store->save($state);
            return $state;
        }
        if ($frame['offset'] < 10000 && $state['entries'] < WPSC\Scanner::MAX_ENTRIES && is_readable($dir)) {
            $it = new DirectoryIterator($dir);
            $it->seek($frame['offset']);
            if ($it->valid() && !$it->isDot()) {
                $name = $it->getFilename();
                $path = $dir . DIRECTORY_SEPARATOR . $name;
                $skip = preg_match('/^(db|database|databases|export|exports)$/iD',$name);
                $resolved = realpath($path);
                $linked = is_link($path)
                    || ($resolved !== false && normalized($resolved) !== normalized($path));
                $relEntry = ltrim($rel.'/'.$name,'/');
                $store->context=$relEntry;
                if (!$linked && !$skip && (!WPSC\Scanner::allowed($relEntry,true) || (!is_dir($path) && !WPSC\Scanner::allowed($relEntry)))) {
                    $store->countExcluded(is_dir($path) ? 'excluded_directory' : 'excluded_file');
                }
                if ($skip || $linked) {
                    $store->countExcluded($linked ? 'linked_entry' : 'db_or_export_directory');
                    if ($linked) { $store->emit(['kind'=>'audit','reason'=>'symlink_excluded'],$state['run'].':symlink'); }
                    $state['stack'][$i]['offset']++;
                    $state['entries']++;
                    $store->save($state);
                    return $state;
                }
            }
        }
    }
    return $scanner->tick(time(), 1);
}
function tickUploads(WPSC\UploadScanner $scanner, WPSC\LocalStore $store, string $root): void {
    $s=$store->uploadState();
    if ($s['phase']==='walk' && $s['stack']) {
        $i=count($s['stack'])-1;
        $frame=$s['stack'][$i];
        $path=$frame['path'];
        $store->context=$path;
        if (!str_starts_with($path.'/', 'wp-content/uploads/') || preg_match('~(?:^|/)\.{1,2}(?:/|$)~',$path) || str_contains($path,'\\')) {
            throw new RuntimeException('invalid_checkpoint');
        }
        $dir=$root.DIRECTORY_SEPARATOR.str_replace('/',DIRECTORY_SEPARATOR,$path);
        if (normalized((string)realpath($dir))!==normalized($dir) || is_link($dir)) {
            $s['coverage']=false;
            $s['deletions_safe']=false;
            array_pop($s['stack']);
            $store->emit(['kind'=>'coverage','reason'=>'uploads_unavailable'],$s['run'].':unavailable');
            $store->saveUploadState($s);
            return;
        }
        if ($frame['offset']<10000 && $s['entries']<WPSC\Scanner::MAX_ENTRIES && is_readable($dir)) {
            $it=new DirectoryIterator($dir);
            $it->seek($frame['offset']);
            if ($it->valid() && !$it->isDot()) {
                $store->context=$path.'/'.$it->getFilename();
                $entry=$dir.DIRECTORY_SEPARATOR.$it->getFilename();
                $actual=realpath($entry);
                if (is_link($entry) || ($actual!==false && normalized($actual)!==normalized($entry))) {
                    $store->countExcluded('uploads_link');
                    $s['stack'][$i]['offset']++;
                    $s['entries']++;
                    $store->saveUploadState($s);
                    return;
                }
                if (is_file($entry) && !preg_match('/\.(?:php[0-9]*|phtml|pht|phar|phps|shtml|cgi|pl|py|asp|aspx|jsp)$/iD',$entry)) {
                    $store->countExcluded('uploads_non_executable');
                }
            }
        }
    }
    $scanner->tick(time(),1);
}
function operate(array $args): int {
    $command = $args[1] ?? '';
    $withConsent = $command === 'approve' && count($args) === 6 && $args[5] === '--accept-executable-uploads';
    $count = in_array($command,['approve','resolve'],true) ? 5 : 4;
    if (!in_array($command,['start','tick','run','status','approve','resolve'],true) || (count($args) !== $count && !$withConsent)) {
        fwrite(STDERR,"Usage: php integrity.php COMMAND ABS_COPY ABS_STATE [RUN_ID | FILE_ID] [--accept-executable-uploads]\n");
        return 2;
    }
    $root = exactDirectory($args[2]);
    $dir = exactDirectory($args[3]);
    $rootKey = normalized($root);
    $dirKey = normalized($dir);
    if ($rootKey === $dirKey || str_starts_with($dirKey.'/', $rootKey.'/')
        || str_starts_with($rootKey.'/', $dirKey.'/')) { throw new RuntimeException('state_location_invalid'); }
    if (!is_dir($root.'/wp-includes')
        || !is_dir($root.'/wp-admin')) { throw new RuntimeException('invalid_scope'); }
    umask(0077);
    $identity = hash('sha256',$rootKey);
    if ($command === 'resolve' && !file_exists($dir.'/integrity.sqlite') && !is_link($dir.'/integrity.sqlite')) {
        throw new RuntimeException('start_required');
    }
    // Windows may return a short DOS alias for the system temporary directory.
    $tempPath = sys_get_temp_dir();
    absoluteLocalPath($tempPath);
    // Keep linked ancestors out of the lock path while accepting a real directory's DOS alias.
    for ($part = $tempPath; dirname($part) !== $part; $part = dirname($part)) {
        $meta = @lstat($part);
        if (!$meta || ($meta['mode'] & 0170000) !== 0040000 || is_link($part)) {
            throw new RuntimeException('unsafe_lock');
        }
    }
    $lockDirectory = realpath($tempPath);
    if ($lockDirectory === false || !is_dir($lockDirectory)) { throw new RuntimeException('unsafe_lock'); }
    $locks = [lockFile($lockDirectory . DIRECTORY_SEPARATOR . 'wpsc-'.$identity.'.lock'), lockFile($dir.'/scan.lock')];
    $dbPath = $dir.'/integrity.sqlite';
    foreach (['','-journal','-wal','-shm'] as $ext) {
        $p = $dbPath.$ext;
        if (is_link($p) || (file_exists($p) && (!is_file($p) || normalized((string)realpath($p)) !== normalized($p)))) {
            throw new RuntimeException('unsafe_state');
        }
    }
    if (!class_exists('PDO') || !in_array('sqlite',PDO::getAvailableDrivers(),true)) { throw new RuntimeException('pdo_sqlite_missing'); }
    $db = new PDO('sqlite:'.$dbPath, null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    $store = new WPSC\LocalStore($db,$identity);
    $scanner = new WPSC\Scanner($root,$store);
    $uploads = new WPSC\UploadScanner($root,$store);
    $state = $store->state();
    $done = $state && $state['complete'] && ($store->uploadState()['complete'] ?? false);
    if ($command === 'resolve') {
        echo json_encode(['relative_path'=>$store->resolve($args[4])],JSON_THROW_ON_ERROR),PHP_EOL;
        return 0;
    }
    if ($command === 'approve') {
        $db->beginTransaction();
        $store->approve($args[4],$withConsent);
        $db->commit();
    } elseif ($command === 'start' || ($command === 'run' && (!$state || $done))) {
        if ($state && !$done) { throw new RuntimeException('scan_in_progress'); }
        $db->beginTransaction();
        $store->beginRun();
        $state = $scanner->start(time());
        $uploads->start(time());
        $db->commit();
    }
    if (!$state) { throw new RuntimeException('start_required'); }
    if (in_array($command,['tick','run'],true)) {
        do {
            // Commit exactly one upstream step. Restart resumes at the committed entry.
            $db->beginTransaction();
            if (!$state['complete']) {
                $state = tickOnce($scanner,$store,$root);
            } else {
                $u=$store->uploadState();
                if (!$u['complete']) { tickUploads($uploads,$store,$root); }
            }
            $db->commit();
        } while ($command === 'run' && !($state['complete'] && $store->uploadState()['complete']));
    }
    $result = $store->result($state);
    echo json_encode($result,JSON_THROW_ON_ERROR), PHP_EOL;
    if (!$result['coverage'] || !$result['complete'] || !$result['has_baseline']) { return 3; }
    return $state['complete'] && !$result['approved'] && in_array('integrity',array_column($result['events'],'kind'),true) ? 1 : 0;
}
ini_set('display_errors','0');
set_error_handler(static function ($level,$message) {
    if (error_reporting() & $level) { throw new RuntimeException('local_io_failed'); }
    return false;
});
try { exit(operate($argv)); }
catch (Throwable $e) {
    $known = ['absolute_local_path_required','directory_missing','linked_path','state_location_invalid','pdo_sqlite_missing','unsafe_lock','unsafe_state','invalid_checkpoint','local_io_failed','busy','scan_in_progress','upload_review_required','invalid_file_id','file_id_not_found','approval_refused','start_required','invalid_scope','different_root'];
    fwrite(STDERR,json_encode(['error'=>in_array($e->getMessage(),$known,true) ? $e->getMessage() : 'local_scan_failed']).PHP_EOL);
    exit(2);
}
