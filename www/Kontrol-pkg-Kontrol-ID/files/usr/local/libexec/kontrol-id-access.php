#!/usr/local/bin/php -q
<?php
/* A single bounded control-plane process. PF forwards application traffic;
 * passwords and request bodies never pass through this controller. */
require_once('/usr/local/pkg/kontrol_id.inc');
if (posix_geteuid() !== 0) { exit(1); }
umask(0077);
$watchdog = in_array('--watchdog', $argv, true);
if ($watchdog) {
	$r = json_decode((string)@file_get_contents(KID_ACCESS_RUNTIME), true);
	$state = json_decode((string)@file_get_contents(KID_ACCESS_STATE), true);
	if (empty($r['enabled']) || ($state['updated'] ?? 0)>=time()-5) { exit; }
	/* Independent minute watchdog closes network leases if the supervised
	 * controller cannot recover. Normal expiry is enforced every second. */
	foreach (array_keys($state['sessions'] ?? array()) as $ip) {
		if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
			exec('/sbin/pfctl -k ' . escapeshellarg($ip) . ' >/dev/null 2>&1');
		}
	}
	file_put_contents(KID_ACCESS_DIR . '/closed.txt', "\n");
	file_put_contents(KID_ACCESS_DIR . '/pending.txt', implode("\n", kontrol_id_access_pending($r['sources'], array())) . "\n");
	exec('/sbin/pfctl -t KID_ACCESS_AUTH -T replace -f ' . KID_ACCESS_DIR . '/closed.txt 2>/dev/null');
	exec('/sbin/pfctl -t KID_ACCESS_PENDING -T replace -f ' . KID_ACCESS_DIR . '/pending.txt 2>/dev/null');
	exec('/sbin/pfctl -t KID_ACCESS_CAPTURE -T replace -f ' . KID_ACCESS_DIR . '/pending.txt 2>/dev/null');
	@unlink(KID_ACCESS_STATE);
	exit;
}
$lock = fopen(KID_ACCESS_DIR . '/controller.lock', 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) { exit(0); }
$running = true;
pcntl_async_signals(true);
pcntl_signal(SIGTERM, function() use (&$running) { $running = false; });
pcntl_signal(SIGINT, function() use (&$running) { $running = false; });

function kid_access_pf($table, array $ips) {
	$path = KID_ACCESS_DIR . '/' . $table . '.txt';
	file_put_contents($path, implode("\n", $ips) . "\n", LOCK_EX);
	$output = array(); $status = 1;
	exec('/sbin/pfctl -t ' . escapeshellarg($table) . ' -T replace -f ' . escapeshellarg($path) . ' 2>/dev/null', $output, $status);
	return $status === 0;
}

function kid_access_expire($ip, SQLite3 $identities) {
	exec('/sbin/pfctl -k ' . escapeshellarg($ip) . ' >/dev/null 2>&1');
	$stmt = $identities->prepare("DELETE FROM portal_sessions WHERE ip=:ip AND backend LIKE 'kontrol-access:%'");
	$stmt->bindValue(':ip', $ip, SQLITE3_TEXT); $stmt->execute();
	$stmt = $identities->prepare('DELETE FROM identities WHERE ip=:ip');
	$stmt->bindValue(':ip', $ip, SQLITE3_TEXT); $stmt->execute();
}

$state = json_decode((string)@file_get_contents(KID_ACCESS_STATE), true);
$previous = $state['sessions'] ?? array();
$clear_direct_states = true;
$db = kontrol_id_access_db();
$identities = new SQLite3(KONTROL_ID_DB);
$identities->busyTimeout(1000);
$last_cleanup = 0;
$lookups = array();
$next_lookup = array();
try {
	while ($running) {
		$r = json_decode((string)@file_get_contents(KID_ACCESS_RUNTIME), true);
		if (empty($r['enabled'])) { break; }
		$now = time();
		$devices = kontrol_id_access_devices($r);
		$neighbors = kontrol_id_access_neighbors();
		$real_interfaces = array_column($r['interfaces'], 'real');
		foreach ($lookups as $ip=>$lookup) {
			$status = proc_get_status($lookup['process']);
			if (!$status['running'] || $lookup['started']<$now-8) {
				if ($status['running']) { proc_terminate($lookup['process'], SIGKILL); }
				proc_close($lookup['process']); unset($lookups[$ip]);
			}
		}
		$sessions = array();
		$rows = $db->query('SELECT * FROM sessions');
		$stored = array();
		while ($row = $rows->fetchArray(SQLITE3_ASSOC)) { $stored[] = $row; }
		$rows->finalize();
		foreach ($stored as $row) {
			$ip = $row['ip'];
			$neighbor = $neighbors[$ip] ?? null;
			$wrong_device = $row['mac'] !== '' && is_array($neighbor) && $neighbor['mac'] !== $row['mac'];
			if (isset($devices[$ip]) || $wrong_device || (int)$row['expires'] <= $now || !kontrol_id_access_contains($ip, $r['sources'])) {
				kontrol_id_access_revoke($ip, false);
				kid_access_expire($ip, $identities);
				continue;
			}
			if ($row['mac'] !== '' && (!is_array($neighbor) || !in_array($neighbor['interface'], $real_interfaces, true))) {
				continue; // Suspend a directly attached endpoint with an unverifiable neighbor.
			}
			$sessions[$ip] = array('username'=>$row['username'], 'backend'=>$row['backend'],
				'expires'=>(int)$row['expires'], 'source'=>'portal');
		}
		/* Provisioner identities retain the existing short cache TTL. Never
		 * turn an unknown/negative/stale result into a network authorization. */
		if (!empty($r['auto_identity'])) {
			$revoked = array();
			$blocked = $db->query('SELECT ip FROM revocations WHERE expires > ' . $now);
			while ($row = $blocked->fetchArray(SQLITE3_ASSOC)) { $revoked[$row['ip']] = true; }
			$rows = $identities->query("SELECT ip,username,source,expires_at FROM identities
				WHERE expires_at > " . $now . " AND source IN ('registered-id','winrm','hostname')");
			if ($rows) { while ($row = $rows->fetchArray(SQLITE3_ASSOC)) {
				$ip = $row['ip'];
				if (isset($devices[$ip]) || isset($sessions[$ip]) || isset($revoked[$ip]) || !kontrol_id_access_contains($ip, $r['sources']) ||
					!isset($neighbors[$ip]) || !in_array($neighbors[$ip]['interface'], $real_interfaces, true) ||
					$row['username'] === '' || strtolower($row['username']) === 'unknown') { continue; }
				$sessions[$ip] = array('username'=>$row['username'],'backend'=>'Provisioner',
					'expires'=>(int)$row['expires_at'],'source'=>$row['source']);
			} }
			/* Refresh known provisioned stations when their short identity
			 * lease expires. Never scan a subnet or create one helper per HTTP
			 * request; at most four lookups run outside the proxy worker pool. */
			$rows = $identities->query('SELECT e.ip, MAX(i.expires_at) AS expires FROM endpoints e
				LEFT JOIN identities i ON i.ip=e.ip WHERE e.revoked=0 GROUP BY e.ip');
			if ($rows) { while ($row=$rows->fetchArray(SQLITE3_ASSOC)) {
				$ip=$row['ip'];
				if (count($lookups)>=4) { break; }
				if (isset($devices[$ip]) || isset($lookups[$ip]) || isset($revoked[$ip]) || !isset($neighbors[$ip]) ||
					!kontrol_id_access_contains($ip,$r['sources']) ||
					(int)$row['expires']>$now || ($next_lookup[$ip]??0)>$now) { continue; }
				$process=proc_open(array('/usr/local/libexec/kontrol-identity-helper','--config',KONTROL_ID_CONF,'--lookup',$ip),
					array(0=>array('file','/dev/null','r'),1=>array('file','/dev/null','w'),2=>array('file','/dev/null','w')),$pipes);
				if (is_resource($process)) { $lookups[$ip]=array('process'=>$process,'started'=>$now); }
				$next_lookup[$ip]=$now+30;
			} $rows->finalize(); }
		}
		foreach (array_diff(array_keys($previous), array_keys($sessions)) as $ip) { kid_access_expire($ip, $identities); }
		$ips = array_keys($sessions);
		/* Close expired flows before allowing new flows. All tables must be
		 * installed before reporting a station as authorized to CAPPORT. */
		$allow_direct = !empty($r['allow_direct']);
		// Keep devices in PENDING for the direct-egress block. Only their HTTP
		// capture is bypassed, so the normal proxy redirection can handle them.
		$pending = kontrol_id_access_pending($r['sources'], $ips);
		$capture = $devices ? kontrol_id_access_pending($r['sources'], array_merge($ips, array_keys($devices))) : $pending;
		if (!kid_access_pf('KID_ACCESS_AUTH', $allow_direct ? $ips : array()) ||
			!kid_access_pf('KID_ACCESS_PENDING', $pending) ||
			!kid_access_pf('KID_ACCESS_CAPTURE', $capture)) {
			@unlink(KID_ACCESS_STATE);
			usleep(500000); continue;
		}
		// Remove states opened by the old portal pass when switching to explicit proxy.
		// Operator firewall exceptions use their own rules and keep their states.
		if (!$allow_direct && $clear_direct_states) {
			$output = array();
			exec('/sbin/pfctl -k label -k ' . escapeshellarg(KID_ACCESS_DIRECT_LABEL) . ' 2>&1', $output, $status);
			if ($status !== 0) {
				syslog(LOG_ERR, '[Kontrol-ID portal] Could not clear direct portal states: ' . implode(' ', $output));
				@unlink(KID_ACCESS_STATE);
				sleep(2);
				continue;
			}
		}
		$clear_direct_states = $allow_direct;
		foreach ($sessions as $ip=>$row) {
			if ($row['source'] !== 'portal') { continue; }
			$stmt = $identities->prepare("INSERT INTO portal_sessions(ip,username,backend,created_at,expires_at,revoked)
				VALUES(:ip,:username,:backend,:created,:expires,0) ON CONFLICT(ip) DO UPDATE SET
				username=excluded.username,backend=excluded.backend,expires_at=excluded.expires_at,revoked=0");
			foreach (array('ip'=>$ip,'username'=>$row['username'],'backend'=>'kontrol-access:' . $row['backend'],
				'created'=>$now,'expires'=>min($row['expires'],$now+3)) as $key=>$value) {
				$stmt->bindValue(':' . $key, $value, is_int($value) ? SQLITE3_INTEGER : SQLITE3_TEXT);
			}
			$stmt->execute();
		}
		kontrol_id_atomic_write(KID_ACCESS_STATE, json_encode(array('updated'=>$now,'sessions'=>$sessions,'devices'=>$devices)), 0640, 'proxy');
		$previous = $sessions;
		if ($last_cleanup < $now-60) {
			$db->exec('DELETE FROM revocations WHERE expires <= ' . $now);
			$identities->exec('DELETE FROM auth_attempts WHERE attempted_at < ' . ($now-86400));
			$last_cleanup = $now;
		}
		sleep(1);
	}
} finally {
	foreach ($lookups as $lookup) { proc_terminate($lookup['process'], SIGKILL); proc_close($lookup['process']); }
	@unlink(KID_ACCESS_STATE);
	kid_access_pf('KID_ACCESS_AUTH', array());
	if (!empty($r['sources'])) {
		$closed = kontrol_id_access_pending($r['sources'], array());
		kid_access_pf('KID_ACCESS_PENDING', $closed);
		kid_access_pf('KID_ACCESS_CAPTURE', $closed);
	}
	foreach (array_keys($previous) as $ip) { kid_access_expire($ip, $identities); }
	$identities->close(); $db->close();
}
