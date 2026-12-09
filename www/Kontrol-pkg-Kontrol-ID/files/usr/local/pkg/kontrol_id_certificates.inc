<?php
/* The Windows listener and the appliance client have independent keys.
 * Only the appliance key is rotated unattended. Never replace a trust root here. */
const KID_WINRM_LEAF_DAYS = 3650;
const KID_WINRM_RENEW_DAYS = 180;

function kontrol_id_cert_expiry($item) {
	$pem = base64_decode($item['crt'] ?? '', true);
	$parsed = $pem ? @openssl_x509_parse($pem) : false;
	return (int)($parsed['validTo_time_t'] ?? 0);
}

function kontrol_id_winrm_lifetime($ca) {
	$details = @openssl_x509_parse(base64_decode($ca['crt'] ?? ''));
	// Reserve one day for issuance time, clock differences and CA maintenance.
	$days = (int)floor((($details['validTo_time_t'] ?? 0) - time()) / 86400) - 1;
	if (!$details || $details['validFrom_time_t'] > time() || $days < 1) {
		throw new RuntimeException('WinRM signing CA is invalid or expires in less than two days.');
	}
	return min(KID_WINRM_LEAF_DAYS, $days);
}

function kontrol_id_cert_status($until, $now) {
	if (!$until) { return ['default','Unknown',null]; }
	$days = (int)ceil(($until - $now) / 86400);
	if ($until <= $now) { return ['danger','Expired',0]; }
	if ($days <= 30) { return ['danger','Critical',$days]; }
	if ($days <= 90) { return ['warning','Attention',$days]; }
	if ($days <= KID_WINRM_RENEW_DAYS) { return ['warning','Renew soon',$days]; }
	return ['success','Valid',$days];
}

function kontrol_id_issue_winrm_client($ca, $ref) {
	$client = ['refid'=>$ref,'descr'=>'Kontrol-ID WinRM Client'];
	$dn = ['organizationName'=>'Kontrol','organizationalUnitName'=>'Kontrol-ID',
		'commonName'=>'Kontrol-ID-WinRM-Client'];
	$days = kontrol_id_winrm_lifetime($ca);
	if (!cert_create($client, $ca['refid'], '3072', $days, $dn, 'user', 'sha256') ||
		!kontrol_id_certificate_matches_ca($client, $ca) ||
		!openssl_x509_check_private_key(base64_decode($client['crt']), base64_decode($client['prv'])) ||
		kontrol_id_cert_expiry($client) > kontrol_id_cert_expiry($ca)) {
		throw new RuntimeException('Failed to issue a valid WinRM client certificate.');
	}
	return $client;
}

function kontrol_id_station_stage(SQLite3 $db, $previous, array $station) {
	if (kontrol_id_station_id_in_use($db, $station['registered_id'], $previous)) {
		throw new DomainException('Este ID já está em uso por outra estação.');
	}
	$token = bin2hex(random_bytes(32));
	$stmt = $db->prepare('INSERT INTO station_renewals(token_hash,previous_fp,station,deadline)
		SELECT :hash,cert_sha256,:station,:deadline FROM endpoints WHERE cert_sha256=:fp AND revoked=0');
	$stmt->bindValue(':hash', hash('sha256', $token), SQLITE3_TEXT);
	$stmt->bindValue(':fp', $previous, SQLITE3_TEXT);
	$stmt->bindValue(':station', json_encode($station, JSON_THROW_ON_ERROR), SQLITE3_TEXT);
	$stmt->bindValue(':deadline', time()+900, SQLITE3_INTEGER);
	if (!$stmt->execute() || $db->changes() !== 1) { throw new DomainException('Station enrollment changed.'); }
	return $token;
}

function kontrol_id_station_pending(SQLite3 $db, $token, $ip) {
	if (!is_string($token) || !preg_match('/^[a-f0-9]{64}$/D', $token)) { return false; }
	$stmt = $db->prepare('SELECT * FROM station_renewals WHERE token_hash=:hash AND deadline>=:now');
	$stmt->bindValue(':hash', hash('sha256', $token), SQLITE3_TEXT);
	$stmt->bindValue(':now', time(), SQLITE3_INTEGER);
	$row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
	if (!$row) { return false; }
	$row['station'] = json_decode($row['station'], true, 16, JSON_THROW_ON_ERROR);
	if ($row['station']['ip'] !== $ip) { return false; }
	$stmt = $db->prepare('SELECT 1 FROM endpoints WHERE cert_sha256=:fp AND revoked=0');
	$stmt->bindValue(':fp', $row['confirmed'] ? $row['station']['cert_sha256'] : $row['previous_fp'], SQLITE3_TEXT);
	return $stmt->execute()->fetchArray(SQLITE3_NUM) ? $row : false;
}

/* Do the live check outside both the configuration lock and the SQLite writer
 * transaction. Re-read the old fingerprint under lock to defeat removal races. */
function kontrol_id_station_confirm(SQLite3 $db, $token, $ip, callable $probe, callable $lock) {
	$row = kontrol_id_station_pending($db, $token, $ip);
	if (!$row) { throw new DomainException('Renewal expired or station removed.'); }
	if ($row['confirmed']) { return false; }
	if (!$probe($row['station'])) { throw new DomainException('WinRM verification failed.'); }
	$lock();
	if (!$db->exec('BEGIN IMMEDIATE')) { throw new RuntimeException('Station database is busy.'); }
	try {
		$row = kontrol_id_station_pending($db, $token, $ip);
		if (!$row) { throw new DomainException('Enrollment changed during verification.'); }
		if ($row['confirmed']) { $db->exec('ROLLBACK'); return false; }
		$replace = $row['previous_fp'] !== $row['station']['cert_sha256'];
		if ($replace) {
			kontrol_id_station_store($db, $row['station'], $row['previous_fp']);
		} else {
			// Initial setup registers before WinRM starts. Discard a transient
			// miss for this binding only, without replacing the portal session.
			$clear = $db->prepare('DELETE FROM identities WHERE ip=:ip AND EXISTS
				(SELECT 1 FROM endpoints WHERE ip=:ip AND cert_sha256=:fp AND revoked=0)');
			$clear->bindValue(':ip', $ip, SQLITE3_TEXT);
			$clear->bindValue(':fp', $row['previous_fp'], SQLITE3_TEXT);
			if (!$clear->execute()) { throw new RuntimeException('Cannot clear initial identity cache.'); }
		}
		$stmt = $db->prepare('UPDATE station_renewals SET confirmed=1 WHERE token_hash=:hash AND confirmed=0');
		$stmt->bindValue(':hash', $row['token_hash'], SQLITE3_TEXT);
		if (!$stmt->execute() || $db->changes() !== 1 || !$db->exec('COMMIT')) {
			throw new RuntimeException('Failed to commit renewal.');
		}
		return $replace;
	} catch (Throwable $e) { $db->exec('ROLLBACK'); throw $e; }
}

const KID_WINRM_COMPUTER_URI = 'http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_ComputerSystem';

/* Use the helper's read-only Get. Identify does not test WMI permissions
 * and can take longer than the entire verification timeout on Windows. */
function kontrol_id_winrm_computer_get($name, $port, $host, $id) {
	$target = htmlspecialchars("https://{$name}:{$port}/wsman", ENT_XML1, 'UTF-8');
	return '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' .
		'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" ' .
		'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">' .
		'<s:Header><a:To>'.$target.'</a:To>' .
		'<w:ResourceURI s:mustUnderstand="true">'.KID_WINRM_COMPUTER_URI.'</w:ResourceURI>' .
		'<a:ReplyTo><a:Address s:mustUnderstand="true">' .
		'http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>' .
		'<a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</a:Action>' .
		'<a:MessageID>uuid:'.$id.'</a:MessageID>' .
		'<w:SelectorSet><w:Selector Name="Name">'.htmlspecialchars($host, ENT_XML1, 'UTF-8').'</w:Selector></w:SelectorSet>' .
		'<w:OperationTimeout>PT5S</w:OperationTimeout></s:Header><s:Body/></s:Envelope>';
}

function kontrol_id_winrm_computer_matches($body, $host, $id) {
	if (!$body || stripos($body, '<!DOCTYPE') !== false) { return false; }
	$xml = @simplexml_load_string($body, 'SimpleXMLElement', LIBXML_NONET);
	if ($xml === false) { return false; }
	$xml->registerXPathNamespace('s', 'http://www.w3.org/2003/05/soap-envelope');
	$xml->registerXPathNamespace('a', 'http://schemas.xmlsoap.org/ws/2004/08/addressing');
	// Windows binds p on the envelope and reuses it for the class in the body.
	$xml->registerXPathNamespace('kidcomputer', KID_WINRM_COMPUTER_URI);
	$relates = $xml->xpath('/s:Envelope/s:Header/a:RelatesTo');
	$names = $xml->xpath('/s:Envelope/s:Body/kidcomputer:Win32_ComputerSystem/kidcomputer:Name');
	// A logged-off station still has a computer name, even when UserName is null.
	return $relates && count($relates) === 1 && strcasecmp((string)$relates[0], 'uuid:'.$id) === 0 &&
		$names && count($names) === 1 && $host !== '' && strcasecmp((string)$names[0], $host) === 0;
}

function kontrol_id_verify_winrm(array $station) {
	$port = (int)kontrol_id_get_settings()['winrm_port'];
	$ip = $station['ip'];
	if (!filter_var($ip, FILTER_VALIDATE_IP) || $port < 1 || $port > 65535) { return false; }
	$name = $station['fqdn'] ?: $station['hostname'];
	$addr = str_contains($ip, ':') ? '['.$ip.']' : $ip;
	// Some HTTP.sys builds return 503 during TLS 1.3 client certificate negotiation.
	// Retry only that response with TLS 1.2, keeping every verification enabled.
	foreach ([STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
		STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT] as $method) {
		$context = stream_context_create(['ssl'=>[
			'verify_peer'=>true,'verify_peer_name'=>true,'peer_name'=>$name,
			'peer_fingerprint'=>['sha256'=>strtolower($station['cert_sha256'])],
			'cafile'=>KONTROL_ID_CA_FILE,'local_cert'=>KONTROL_ID_CLIENT_CERT,'local_pk'=>KONTROL_ID_CLIENT_KEY,
			'crypto_method'=>$method,'disable_compression'=>true
		]]);
		$socket = @stream_socket_client("tls://{$addr}:{$port}", $errno, $errstr, 4, STREAM_CLIENT_CONNECT, $context);
		if (!$socket) { return false; }
		try {
			$id = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex(random_bytes(16)), 4));
			$soap = kontrol_id_winrm_computer_get($name, $port, $station['hostname'], $id);
			$http = "POST /wsman HTTP/1.1\r\nHost: {$name}:{$port}\r\nConnection: close\r\n" .
				"Authorization: http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual\r\n" .
				"Content-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: ".strlen($soap)."\r\n\r\n".$soap;
			stream_set_timeout($socket, 3);
			if (@fwrite($socket,$http) !== strlen($http)) { return false; }
			$status = @fgets($socket,256);
			if ($status && preg_match('~^HTTP/1\.[01] 503\b~', $status)) { continue; }
			if (!$status || !preg_match('~^HTTP/1\.[01] 200\b~', $status)) { return false; }
			$body = (string)@stream_get_contents($socket, 163840);
			$body = explode("\r\n\r\n",$body,2)[1] ?? '';
			return kontrol_id_winrm_computer_matches($body, $station['hostname'], $id);
		} finally { fclose($socket); }
	}
	return false;
}

function kontrol_id_certificate_schedule($enabled) {
	$command = '/usr/local/bin/php -q /usr/local/libexec/kontrol-id-certificates.php';
	install_cron_job($command, $enabled, '17', '3', '*', '*', '*', 'root', false);
}

function kontrol_id_certificate_warning($until, $now) {
	if (!$until) { return 'unknown'; }
	foreach ([0,30,90,180] as $days) {
		if ($until <= $now + $days * 86400) { return $days === 0 ? 'expired' : 'within '.$days.' days'; }
	}
	return '';
}

function kontrol_id_certificate_inventory($settings) {
	return [
		'CA'=>kontrol_id_cert_expiry(kontrol_id_extract_item(lookup_ca($settings['ca_ref']))),
		'WinRM Client'=>kontrol_id_cert_expiry(kontrol_id_extract_item(lookup_cert($settings['client_cert_ref'])))
	];
}

/* Certificate mappings in Windows use issuer + subject, not the leaf serial.
 * Keep the existing refid, subject and issuer. Never rotate an imported client. */
function kontrol_id_rotate_winrm_client($settings) {
	$ca = kontrol_id_extract_item(lookup_ca($settings['ca_ref']));
	$old = kontrol_id_extract_item(lookup_cert($settings['client_cert_ref']));
	$expiry = kontrol_id_cert_expiry($old);
	if (!$expiry || $expiry > time() + KID_WINRM_RENEW_DAYS * 86400 ||
		($old['descr'] ?? '') !== 'Kontrol-ID WinRM Client' ||
		!kontrol_id_certificate_matches_ca($old,$ca)) { return false; }
	// A near-expiry CA must be handled by an administrator. Avoid daily reissuance.
	if (kontrol_id_winrm_lifetime($ca) <= KID_WINRM_RENEW_DAYS) { return false; }
	$index = null;
	foreach (config_get_path('cert', []) as $i=>$entry) {
		if (($entry['refid'] ?? '') === $settings['client_cert_ref']) { $index = $i; break; }
	}
	if ($index === null) { throw new RuntimeException('WinRM client reference missing.'); }
	$new = kontrol_id_issue_winrm_client($ca,$old['refid']);
	if (openssl_x509_parse(base64_decode($new['crt']))['subject'] !=
		openssl_x509_parse(base64_decode($old['crt']))['subject']) {
		throw new RuntimeException('WinRM certificate subject changed. Manual review required.');
	}
	config_set_path('cert/'.$index, $new);
	try {
		kontrol_id_write_pki();
		if (!hash_equals(base64_decode($new['crt']), (string)@file_get_contents(KONTROL_ID_CLIENT_CERT)) ||
			!hash_equals(base64_decode($new['prv']), (string)@file_get_contents(KONTROL_ID_CLIENT_KEY))) {
			throw new RuntimeException('WinRM runtime certificate update failed.');
		}
		if (write_config('Kontrol-ID automatically renewed the appliance WinRM client certificate.') === false) {
			throw new RuntimeException('Cannot save WinRM client certificate.');
		}
	} catch (Throwable $error) {
		config_set_path('cert/'.$index,$old);
		kontrol_id_write_pki();
		throw $error;
	}
	return true;
}

function kontrol_id_certificate_maintenance() {
	kontrol_id_station_change_lock();
	config_read_file(true, false);
	$settings = kontrol_id_get_settings();
	$messages = [];
	try { kontrol_id_rotate_winrm_client($settings); }
	catch (Throwable $e) { $messages[] = 'WinRM client renewal failed. Check the CA and runtime credentials.'; }
	$now = time();
	foreach (kontrol_id_certificate_inventory($settings) as $label=>$until) {
		$warning = kontrol_id_certificate_warning($until,$now);
		if ($warning !== '') { $messages[] = $label.' validity: '.$warning.'.'; }
	}
	$db = new SQLite3(KONTROL_ID_DB);
	$db->busyTimeout(3000);
	$db->enableExceptions(true);
	try {
		kontrol_id_station_identity_schema($db);
		$counts = [];
		$result = $db->query('SELECT cert_until FROM endpoints WHERE revoked=0');
		while ($row = $result->fetchArray(SQLITE3_ASSOC)) {
			$warning = kontrol_id_certificate_warning((int)$row['cert_until'],$now);
			if ($warning !== '') { $counts[$warning] = ($counts[$warning] ?? 0) + 1; }
		}
		$result->finalize();
		ksort($counts);
		foreach ($counts as $warning=>$count) { $messages[] = "Station certificates ($warning): $count."; }
		$db->exec('DELETE FROM station_renewals WHERE deadline<'.$now);
		$db->exec('CREATE TABLE IF NOT EXISTS certificate_alerts(id INTEGER PRIMARY KEY, digest TEXT NOT NULL)');
		$digest = hash('sha256',implode("\n",$messages));
		if ($db->querySingle('SELECT digest FROM certificate_alerts WHERE id=1') !== $digest) {
			if ($messages) {
				file_notice('Kontrol-ID', implode(' ', $messages).' Renew station certificates manually with the Provisioner.',
					'Kontrol-ID certificates', '/kontrol_id_status.php?view=stations');
			}
			$stmt=$db->prepare('INSERT OR REPLACE INTO certificate_alerts(id,digest) VALUES(1,:digest)');
			$stmt->bindValue(':digest',$digest,SQLITE3_TEXT);
			$stmt->execute();
		}
	} finally { $db->close(); }
}
