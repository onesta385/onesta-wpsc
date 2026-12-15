<?php
// SPDX-License-Identifier: GPL-2.0-or-later
declare(strict_types=1);
namespace WPSC;

use PDO;

/** A private, per-root SQLite store. One transaction covers all changes in each tick. */
final class LocalStore implements ScanStore, UploadStore {
    public string $context = "";

    public function __construct(private PDO $db, string $identity) {
        $db->exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS baseline (path TEXT PRIMARY KEY, hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS observed (path TEXT PRIMARY KEY, hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS exclusions (k TEXT PRIMARY KEY,n INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS locations (id TEXT PRIMARY KEY,path TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (k TEXT PRIMARY KEY, detail TEXT NOT NULL);');
        $set = $db->prepare("INSERT OR IGNORE INTO meta VALUES ('identity', ?)");
        $set->execute([$identity]);
        if ($db->query("SELECT v FROM meta WHERE k='identity'")->fetchColumn() !== $identity) {
            throw new \RuntimeException('different_root');
        }
    }
    public function state(): ?array {
        $s = $this->db->query("SELECT v FROM meta WHERE k='state'")->fetchColumn();
        return $s === false ? null : json_decode($s, true, 32, JSON_THROW_ON_ERROR);
    }
    public function save(array $state): void {
        $this->db->prepare("INSERT OR REPLACE INTO meta VALUES ('state', ?)")->execute([json_encode($state, JSON_THROW_ON_ERROR)]);
    }
    public function beginRun(): void {
        $this->db->exec("DELETE FROM observed; DELETE FROM events; DELETE FROM exclusions; DELETE FROM locations; DELETE FROM meta WHERE k IN ('state','uploads')");
    }
    public function file(string $path): ?array {
        $q = $this->db->prepare('SELECT hash AS baseline FROM baseline WHERE path=?');
        $q->execute([$path]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
    public function observe(string $path, string $hash, string $run): void {
        $this->db->prepare('INSERT OR REPLACE INTO observed VALUES (?,?)')->execute([$path,$hash]);
    }
    public function missing(string $run, string $after, int $limit): array {
        $q = $this->db->prepare("SELECT path FROM baseline b WHERE path NOT GLOB 'wp-content/uploads/*' AND path > ? AND NOT EXISTS
            (SELECT 1 FROM observed o WHERE o.path=b.path) ORDER BY path LIMIT 1");
        $q->execute([$after]);
        $rows = $q->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $row) {
            if (!Scanner::allowed($row['path'])) { throw new \RuntimeException('invalid_baseline'); }
        }
        if ($rows) { $this->context = $rows[0]['path']; }
        return $rows;
    }
    public function countExcluded(string $reason): void {
        $this->db->prepare('INSERT INTO exclusions VALUES (?,1) ON CONFLICT(k) DO UPDATE SET n=n+1')->execute([$reason]);
    }
    public function uploadState(): ?array {
        $v=$this->db->query("SELECT v FROM meta WHERE k='uploads'")->fetchColumn();
        return $v===false ? null : json_decode($v,true,64,JSON_THROW_ON_ERROR);
    }
    public function saveUploadState(array $s): void {
        $this->db->prepare("INSERT OR REPLACE INTO meta VALUES ('uploads',?)")->execute([json_encode($s,JSON_THROW_ON_ERROR)]);
    }
    public function uploadFile(string $path): ?array {
        $v=$this->file($path);
        return $v ? ['hash'=>$v['baseline']] : null;
    }
    public function uploadObserve(string $path,string $hash,int $size,string $run): void {
        $this->observe($path,$hash,$run);
    }
    public function uploadMissing(string $run,string $after): ?array {
        $q=$this->db->prepare("SELECT path FROM baseline b WHERE path GLOB 'wp-content/uploads/*' AND path > ?
            AND NOT EXISTS (SELECT 1 FROM observed o WHERE o.path=b.path) ORDER BY path LIMIT 1");
        $q->execute([$after]);
        $row=$q->fetch(PDO::FETCH_ASSOC);
        if ($row && (!preg_match('~^wp-content/uploads/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*$~D',$row['path']))) {
            throw new \RuntimeException('invalid_baseline');
        }
        if ($row) { $this->context = $row['path']; }
        return $row ?: null;
    }
    // A deletion remains pending until the operator approves the complete scan.
    public function uploadRemove(string $path): void {}
    public function hasBaseline(): bool {
        return $this->db->query("SELECT v FROM meta WHERE k='approved'")->fetchColumn() !== false;
    }
    private function location(string $path): string {
        $id = hash('sha256', $path);
        $this->db->prepare('INSERT OR IGNORE INTO locations VALUES (?,?)')->execute([$id,$path]);
        return $id;
    }
    public function resolve(string $id): string {
        if (!preg_match('/^[0-9a-f]{64}$/D',$id)) { throw new \RuntimeException('invalid_file_id'); }
        $q = $this->db->prepare('SELECT path FROM locations WHERE id=?');
        $q->execute([$id]);
        $path = $q->fetchColumn();
        if ($path !== false) { return $path; }
        foreach ($this->db->query('SELECT path FROM observed UNION SELECT path FROM baseline') as $row) {
            if (hash('sha256',$row['path']) === $id) { return $row['path']; }
        }
        throw new \RuntimeException('file_id_not_found');
    }
    private function uploadIds(): array {
        $files = $this->db->query("SELECT path FROM observed WHERE path GLOB 'wp-content/uploads/*' ORDER BY path");
        $ids = [];
        foreach ($files as $row) { $ids[] = hash('sha256',$row['path']); }
        return $ids;
    }
    public function emit(array $event, string $dedup): void {
        $safe = ['kind' => $event['kind']];
        if ($event['kind'] === 'integrity') {
            $upload = ($event['file']['reason'] ?? '') === 'executable_upload';
            if (!$upload && !$this->hasBaseline()) { return; }
            if ($upload) { $safe['reason'] = 'executable_upload'; }
            if ($this->context !== '' && hash('sha256',$this->context) === $event['file_ref']) { $this->location($this->context); }
            $safe += ['change' => $event['change'], 'file_id' => $event['file_ref'], 'relative_path' => $event['file']['relativePath'] ?? null];
        } else {
            $safe['reason'] = $event['reason'];
            if ($event['kind'] === 'coverage' && $this->context !== '') {
                $safe['location_id'] = $this->location($this->context);
                $dedup .= ':'.$safe['location_id'];
            }
        }
        $this->db->prepare('INSERT OR IGNORE INTO events VALUES (?,?)')
            ->execute([hash('sha256',$dedup),json_encode($safe,JSON_THROW_ON_ERROR)]);
    }
    public function result(array $s): array {
        $rows = $this->db->query('SELECT detail FROM events ORDER BY k')->fetchAll(PDO::FETCH_COLUMN);
        $u=$this->uploadState();
        $uploads=$this->uploadIds();
        $excluded=$this->db->query('SELECT k,n FROM exclusions ORDER BY k')->fetchAll(PDO::FETCH_KEY_PAIR);
        $prior=$this->db->query("SELECT v FROM meta WHERE k='baseline_exclusions'")->fetchColumn();
        $delta=null;
        if ($prior !== false) {
            $then=json_decode($prior,true,8,JSON_THROW_ON_ERROR);
            $delta=[];
            foreach (array_unique(array_merge(array_keys($then),array_keys($excluded))) as $kind) {
                $n=(int)($excluded[$kind] ?? 0)-(int)($then[$kind] ?? 0);
                if ($n !== 0) { $delta[$kind]=$n; }
            }
        }
        return ['tool_version'=>'0.1.0-rc.5','started_utc'=>gmdate('c',$s['started']),
                'executable_upload_count'=>count($uploads),'executable_upload_ids'=>$uploads,'run' => $s['run'], 'complete' => $s['complete'] && ($u['complete'] ?? false), 'coverage' => $s['coverage'] && ($u['coverage'] ?? false),
                'has_baseline'=>$this->hasBaseline(), 'uploads_checked'=>(bool)($u['complete'] ?? false),
                'excluded'=>(object)$excluded, 'excluded_delta'=>$delta===null ? null : (object)$delta,
                'observed_files' => (int) $this->db->query('SELECT COUNT(*) FROM observed')->fetchColumn(),
                'approved' => $this->db->query("SELECT v FROM meta WHERE k='approved'")->fetchColumn() === $s['run'],
                'events' => array_map(static fn($v) => json_decode($v,true,8,JSON_THROW_ON_ERROR), $rows)];
    }
    public function approve(string $run, bool $reviewedUploads): void {
        $s = $this->state();
        $u=$this->uploadState();
        if (!$u || !$u['complete'] || !$u['coverage'] || !$s || !$s['complete'] || !$s['coverage'] || (int)$this->db->query('SELECT COUNT(*) FROM observed')->fetchColumn() === 0 || !hash_equals($s['run'],$run)) {
            throw new \RuntimeException('approval_refused');
        }
        if (!$reviewedUploads && $this->uploadIds() && $this->db->query("SELECT v FROM meta WHERE k='approved'")->fetchColumn() !== $run) {
            throw new \RuntimeException('upload_review_required');
        }
        $excluded=$this->db->query('SELECT k,n FROM exclusions ORDER BY k')->fetchAll(PDO::FETCH_KEY_PAIR);
        $this->db->prepare("INSERT OR REPLACE INTO meta VALUES ('baseline_exclusions',?)")->execute([json_encode($excluded,JSON_THROW_ON_ERROR)]);
        $this->db->exec('DELETE FROM baseline; INSERT INTO baseline SELECT path,hash FROM observed;');
        $this->db->prepare("INSERT OR REPLACE INTO meta VALUES ('approved',?)")->execute([$run]);
    }
}
