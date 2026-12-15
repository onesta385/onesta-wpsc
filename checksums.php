<?php
// SPDX-License-Identifier: GPL-2.0-or-later
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { return; }
require __DIR__ . '/core/LocalPath.php';
// Verify only local bytes against a local WordPress.org checksums reply.
function checkDistribution(string $copy, string $manifest, bool $showExtraPaths): array {
    $root = exactDirectory($copy);
    absoluteLocalPath($manifest);
    if (!is_file($manifest)) { throw new RuntimeException('manifest_missing'); }
    if (is_link($manifest) || normalized((string)realpath($manifest)) !== normalized($manifest)) { throw new RuntimeException('linked_path'); }
    if (!is_dir($root.'/wp-admin') || !is_dir($root.'/wp-includes')) { throw new RuntimeException('invalid_scope'); }
    if (filesize($manifest)>2097152) { throw new RuntimeException('manifest_size'); }
    $bytes=file_get_contents($manifest,false,null,0,2097153);
    if (!is_string($bytes) || strlen($bytes)>2097152) { throw new RuntimeException(); }
    $doc=json_decode($bytes,true,8,JSON_THROW_ON_ERROR);
    $items=$doc['checksums'] ?? null;
    if (!is_array($items) || count($items)>20000 || !isset($items['wp-includes/version.php'],$items['wp-settings.php'])) {
        throw new RuntimeException();
    }
    $counts=['match'=>0,'different'=>0,'unavailable'=>0,'out_of_scope'=>0,'extra'=>0,'invalid_name'=>0,'outside_core'=>0];
    $issues=[];
    $listed=[];
    foreach ($items as $name=>$expected) {
        if (!is_string($name) || !is_string($expected) || !preg_match('/^[0-9a-f]{32}$/D',$expected)) { throw new RuntimeException(); }
        // Bundled content can use dotfiles, commas and @ in portable filenames.
        // Count those manifest entries without opening paths outside the core scope.
        if (str_starts_with($name, 'wp-content/')
            && preg_match('~^wp-content/[A-Za-z0-9_.,@-]+(?:/[A-Za-z0-9_.,@-]+)*$~D', $name)
            && !preg_match('~(?:^|/)[.]{1,2}(?:/|$)~', $name)) {
            $counts['outside_core']++;
            $counts['out_of_scope']++;
            continue;
        }
        if (!preg_match('~^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$~D',$name)) {
            $counts['invalid_name']++; $counts['out_of_scope']++; continue;
        }
        if ((!str_starts_with($name,'wp-admin/') && !str_starts_with($name,'wp-includes/')
            && !preg_match('/^(?:wp-[a-z-]+\.php|index\.php|xmlrpc\.php|license\.txt|readme\.html)$/D',$name)) || $name==='wp-config.php') {
            $counts['outside_core']++; $counts['out_of_scope']++; continue;
        }
        $listed[$name]=true;
        $path=$root.DIRECTORY_SEPARATOR.str_replace('/',DIRECTORY_SEPARATOR,$name);
        $canonical=realpath($path);
        if (!$canonical || normalized($canonical)!==normalized($path) || is_link($path) || !is_file($path)
            || !is_readable($path) || filesize($path)>16777216) { $status='unavailable'; }
        else {
            $actual=hash_file('md5',$path);
            $status=$actual===false ? 'unavailable' : ($actual===$expected ? 'match' : 'different');
        }
        $counts[$status]++;
        if ($status!=='match') { $issues[]=['relative_path'=>$name,'status'=>$status]; }
    }
    $todo=['wp-admin', 'wp-includes'];
    $visited=0;
    while ($todo) {
        $relative=array_pop($todo);
        $dir=$root.DIRECTORY_SEPARATOR.str_replace('/',DIRECTORY_SEPARATOR,$relative);
        if (is_link($dir) || normalized((string)realpath($dir))!==normalized($dir) || !is_readable($dir)) {
            $counts['unavailable']++;
            continue;
        }
        try {
            foreach (new FilesystemIterator($dir) as $file) {
                if (++$visited>150000) { $counts['unavailable']++; break 2; }
                $path=$file->getPathname();
                $name=$relative.'/'.$file->getFilename();
                if ($file->isLink() || normalized((string)realpath($path))!==normalized($path)) {
                    $counts['unavailable']++;
                } elseif ($file->isDir()) {
                    $todo[]=$name;
                } elseif (!isset($listed[$name])) {
                    $counts['extra']++;
                    $finding=['file_id'=>hash('sha256',$name),'status'=>'extra'];
                    if ($showExtraPaths && preg_match('//u',$name)) { $finding['relative_path']=$name; }
                    $issues[]=$finding;
                }
            }
        } catch (Throwable $e) { $counts['unavailable']++; }
    }
    return ['manifest_sha256'=>hash('sha256',$bytes),'counts'=>$counts,'findings'=>$issues];
}
ini_set('display_errors','0');
set_error_handler(static function() { throw new RuntimeException('read_failed'); });
try {
    $showExtraPaths = $argc === 4 && $argv[3] === '--show-extra-paths';
    if ($argc !== 3 && !$showExtraPaths) {
        fwrite(STDERR,'Usage: php checksums.php ABS_COPY ABS_MANIFEST [--show-extra-paths]'.PHP_EOL);
        exit(2);
    }
    $report=checkDistribution($argv[1],$argv[2],$showExtraPaths);
    echo json_encode($report,JSON_THROW_ON_ERROR),PHP_EOL;
    exit(($report['counts']['different'] || $report['counts']['extra']) ? 1 : ($report['counts']['unavailable'] || $report['counts']['invalid_name'] || !$report['counts']['match'] ? 3 : 0));
} catch (Throwable $e) {
    $allowed=['absolute_local_path_required','directory_missing','linked_path','invalid_scope','manifest_missing','manifest_size','read_failed'];
    $category=in_array($e->getMessage(),$allowed,true) ? $e->getMessage() : 'invalid_manifest';
    fwrite(STDERR,json_encode(['error'=>$category]).PHP_EOL);
    exit(2);
}
