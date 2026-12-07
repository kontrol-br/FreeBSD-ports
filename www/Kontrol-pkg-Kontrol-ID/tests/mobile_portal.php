<?php
/* Exercise the persistent helper with a private database and no enrolled endpoints. */
require_once __DIR__ . '/../files/usr/local/pkg/kontrol_id_mobile.inc';

function expect_mobile_reply($pipes, $request, $expected) {
	fwrite($pipes[0], $request . "\n");
	$reply = fgets($pipes[1]);
	if ($reply === false || !str_starts_with($reply, 'OK ') || !str_contains($reply, $expected)) {
		throw new RuntimeException("Unexpected helper reply for {$request}: " . trim((string)$reply));
	}
}

foreach (['explicit_identity', 'explicit', 'explicit_no_identity', 'transparent', 'transparent_no_identity'] as $mode) {
	$settings = ['enable'=>'on', 'access_mode'=>$mode, 'mobile_listener'=>'on'];
	if (kontrol_id_mobile_enabled($settings) !== ($mode === 'explicit_identity')) {
		throw new RuntimeException("Wrong mobile listener state for {$mode}");
	}
}
$root = sys_get_temp_dir() . '/kid-mobile-test-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
	file_put_contents($root . '/helper.conf', "enabled=true\ndatabase={$root}/test.db\n");
	$process = proc_open(['/usr/local/libexec/kontrol-identity-helper', '-c', $root . '/helper.conf'],
		[0=>['pipe','r'], 1=>['pipe','w'], 2=>STDERR], $pipes);
	if (!is_resource($process)) { throw new RuntimeException('Helper did not start'); }
	stream_set_timeout($pipes[1], 5);
	$ip = '192.0.2.9';
	$mobile = 'PORTAL ' . $ip;
	expect_mobile_reply($pipes, $mobile, 'tag=needs-login');
	$db = new SQLite3($root . '/test.db');
	$db->enableExceptions(true);
	$now = time();
	$later = $now + 300;
	// A voluntary web login outside the required network scope is proxy-only.
	$db->exec("INSERT INTO portal_sessions VALUES ('$ip','voluntary.user','Local Database',$now,$later,0)");
	expect_mobile_reply($pipes, $ip, 'user=voluntary.user');
	$db->exec('DELETE FROM portal_sessions');
	$db->exec("INSERT INTO identities VALUES ('$ip','desktop.user','registered-id','identified',$now,$later,$later,'')");
	expect_mobile_reply($pipes, $ip, 'user=desktop.user');
	expect_mobile_reply($pipes, $mobile, 'tag=needs-login');
	$db->exec("INSERT INTO portal_sessions VALUES ('$ip','mobile.user','Local Database',$now,$later,0)");
	expect_mobile_reply($pipes, $mobile, 'user=mobile.user');
	$db->exec('UPDATE portal_sessions SET revoked=1');
	expect_mobile_reply($pipes, $mobile, 'tag=needs-login');
	$db->exec("UPDATE portal_sessions SET revoked=0, expires_at=$now");
	expect_mobile_reply($pipes, $mobile, 'tag=needs-login');
	expect_mobile_reply($pipes, $ip, 'user=desktop.user');
	echo "Mobile listener mode, identity isolation, session, expiry and revocation passed.\n";
} finally {
	if (isset($db)) { $db->close(); }
	if (isset($pipes)) { foreach ($pipes as $pipe) { fclose($pipe); } }
	if (isset($process) && is_resource($process)) { proc_close($process); }
	foreach (glob($root . '/*') as $file) { unlink($file); }
	rmdir($root);
}
