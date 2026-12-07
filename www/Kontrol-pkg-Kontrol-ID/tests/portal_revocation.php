<?php
/* Exercise both session stores without accessing any appliance database or PF. */
if (PHP_SAPI !== 'cli') { exit(1); }
function check_revoke($ok, $message) {
	if (!$ok) { throw new RuntimeException($message); }
}
$root = sys_get_temp_dir() . '/kid-revoke-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
	$code = file_get_contents(__DIR__ . '/../files/usr/local/pkg/kontrol_id_access.inc');
	$code = str_replace(['/var/db/kontrol-id-access', '/var/etc/kontrol-id/access-state.json'],
		[$root, $root . '/state.json'], $code);
	file_put_contents($root . '/access.inc', $code);
	require $root . '/access.inc';
	check_revoke(KID_ACCESS_DIR === $root && KID_ACCESS_STATE === $root . '/state.json', 'Unsafe test paths');
	$now = time();
	$end = $now + 7200;
	$db = new SQLite3(':memory:');
	$db->enableExceptions(true);
	$db->exec('CREATE TABLE portal_sessions(ip TEXT PRIMARY KEY, username TEXT, backend TEXT,
		created_at INTEGER, expires_at INTEGER, revoked INTEGER)');
	$db->exec("INSERT INTO portal_sessions VALUES
		('192.0.2.1','user','Local Database',$now,$end,0),
		('192.0.2.2','user','kontrol-access:AD',$now,$end,0),
		('192.0.2.3','other','Local Database',$now,$end,0)");
	$version = kontrol_id_proxy_session_version($db->querySingle("SELECT * FROM portal_sessions WHERE ip='192.0.2.1'", true));
	check_revoke(!kontrol_id_portal_revoke_session($db, '192.0.2.1', 'old'), 'Stale proxy form accepted');
	check_revoke(kontrol_id_portal_revoke_session($db, '192.0.2.1', $version), 'Proxy revoke failed');
	check_revoke(!kontrol_id_portal_revoke_session($db, '192.0.2.1', $version), 'Repeated revoke reported success');
	check_revoke(!is_file($root . '/sessions.db'), 'Proxy-only revoke affected network access');
	$net = kontrol_id_access_db();
	$net->enableExceptions(true);
	$net->exec("INSERT INTO sessions VALUES ('192.0.2.2','user','AD','portal','',$now,$end,'new')");
	file_put_contents(KID_ACCESS_STATE, json_encode(['updated'=>$now, 'sessions'=>[]]));
	check_revoke(!kontrol_id_portal_revoke_session($db, '192.0.2.2', hash('sha256','old')), 'New login revoked');
	check_revoke($net->querySingle('SELECT COUNT(*) FROM sessions') === 1, 'Stale form deleted lease');
	$net->exec("CREATE TRIGGER fail BEFORE INSERT ON revocations BEGIN SELECT RAISE(ABORT,'test rollback'); END");
	try {
		kontrol_id_portal_revoke_session($db, '192.0.2.2', hash('sha256','new'));
		throw new RuntimeException('Database failure silently ignored');
	} catch (Throwable $e) {
		check_revoke(str_contains($e->getMessage(), 'test rollback'), $e->getMessage());
	}
	check_revoke($net->querySingle('SELECT COUNT(*) FROM sessions') === 1, 'Partial revoke on DB error');
	$net->exec('DROP TRIGGER fail');
	check_revoke(kontrol_id_portal_revoke_session($db, '192.0.2.2', hash('sha256','new')), 'Network revoke failed');
	check_revoke($net->querySingle('SELECT COUNT(*) FROM sessions') === 0, 'Lease survived revoke');
	check_revoke($net->querySingle("SELECT expires FROM revocations WHERE ip='192.0.2.2'") > time(), 'Missing auto-login hold');
	check_revoke($db->querySingle("SELECT revoked FROM portal_sessions WHERE ip='192.0.2.3'") === 0, 'Unrelated user affected');
	$net->close();
	$db->close();
	echo "Portal revocation tests passed\n";
} finally {
	foreach (glob($root . '/*') as $path) { unlink($path); }
	rmdir($root);
}
