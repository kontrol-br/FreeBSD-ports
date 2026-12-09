<?php

/* Administrative station identities are metadata bound to an enrolled
 * certificate. They never authenticate an AD/Kerberos/NTLM/Basic user. */
function kontrol_id_station_identity_fields($id, $comment) {
	if (!is_string($id) || !is_string($comment)) {
		throw new InvalidArgumentException('Invalid station identity fields.');
	}
	$id = strtolower(trim($id));
	$comment = trim($comment);
	if ($id !== '' && (!preg_match('/^[a-z0-9][a-z0-9._-]{0,63}$/D', $id) ||
		in_array($id, array('unknown', 'anonymous'), true))) {
		throw new InvalidArgumentException('Use até 64 caracteres no ID: letras sem acento, números, ponto, hífen ou sublinhado.');
	}
	if (strlen($comment) > 960 || !preg_match('//u', $comment) ||
		preg_match('/[\p{Cc}\p{Zl}\p{Zp}]/u', $comment) ||
		preg_match_all('/./us', $comment) > 240) {
		throw new InvalidArgumentException('O comentário deve ter uma única linha com até 240 caracteres.');
	}
	return array('registered_id' => $id, 'station_comment' => $comment);
}

function kontrol_id_station_identity_schema(SQLite3 $db) {
	if (!$db->exec("CREATE TABLE IF NOT EXISTS station_renewals (
		token_hash TEXT PRIMARY KEY, previous_fp TEXT NOT NULL, station TEXT NOT NULL,
		deadline INTEGER NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0)")) {
		throw new RuntimeException('Unable to initialize certificate renewals.');
	}
	foreach (array('endpoints' => array('registered_id', 'station_comment', 'cert_until', 'renew_requested'),
		'enrollment_authorizations' => array('registered_id', 'station_comment', 'previous_fingerprint')) as $table => $fields) {
		$columns = array();
		$result = $db->query('PRAGMA table_info(' . $table . ')');
		while ($result && ($column = $result->fetchArray(SQLITE3_ASSOC))) {
			$columns[$column['name']] = true;
		}
		if ($result) { $result->finalize(); }
		if (empty($columns) || !array_diff($fields, array_keys($columns))) { continue; }
		if (!$db->exec('BEGIN IMMEDIATE')) { throw new RuntimeException('Station database is busy.'); }
		try {
			// Another API request may have completed migration while we waited.
			$result = $db->query('PRAGMA table_info(' . $table . ')');
			while ($result && ($column = $result->fetchArray(SQLITE3_ASSOC))) { $columns[$column['name']] = true; }
			if ($result) { $result->finalize(); }
			foreach ($fields as $field) {
				$type = in_array($field, ['cert_until','renew_requested'], true) ? 'INTEGER NOT NULL DEFAULT 0' : "TEXT NOT NULL DEFAULT ''";
				if (!isset($columns[$field]) && !$db->exec("ALTER TABLE {$table} ADD COLUMN {$field} {$type}")) {
					throw new RuntimeException('Unable to migrate station identity metadata.');
				}
			}
			if (!$db->exec('COMMIT')) { throw new RuntimeException('Unable to commit station schema migration.'); }
		} catch (Throwable $error) { $db->exec('ROLLBACK'); throw $error; }
	}
	if (!$db->exec("CREATE UNIQUE INDEX IF NOT EXISTS endpoints_registered_id ON endpoints(registered_id COLLATE NOCASE) WHERE registered_id<>'' AND revoked=0")) {
		throw new RuntimeException('Unable to enforce unique station IDs.');
	}
}

function kontrol_id_station_id_in_use(SQLite3 $db, $id, $previous_fingerprint = '') {
	if ($id === '') { return false; }
	$stmt = $db->prepare('SELECT 1 FROM endpoints WHERE registered_id=:id COLLATE NOCASE ' .
		'AND revoked=0 AND cert_sha256<>:previous LIMIT 1');
	$stmt->bindValue(':id', $id, SQLITE3_TEXT);
	$stmt->bindValue(':previous', $previous_fingerprint, SQLITE3_TEXT);
	$result = $stmt->execute();
	$found = $result && $result->fetchArray(SQLITE3_NUM);
	if ($result) { $result->finalize(); }
	return (bool)$found;
}

function kontrol_id_station_renewal_proof(SQLite3 $db, array $request, $hostname, $fqdn, array $metadata, $challenge) {
	if (empty($request['renewalCertificate'])) { return ''; }
	$pem = $request['renewalCertificate'];
	$signature = $request['renewalSignature'] ?? '';
	$nonce = $request['renewalNonce'] ?? '';
	$timestamp = (int)($request['renewalTimestamp'] ?? 0);
	if (!is_string($pem) || strlen($pem) > 16384 || !is_string($signature) || strlen($signature) > 8192 ||
		!is_string($nonce) || !preg_match('/^[A-Za-z0-9+\/=]{40,100}$/D', $nonce) || abs(time() - $timestamp) > 300) {
		throw new InvalidArgumentException('Invalid station renewal proof.');
	}
	$certificate = @openssl_x509_read($pem);
	$parsed = $certificate ? @openssl_x509_parse($certificate) : false;
	$signature = base64_decode($signature, true);
	$certificate_hostname = strtolower((string)($parsed['subject']['CN'] ?? ''));
	if (!$parsed || $signature === false || !preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/D', $certificate_hostname)) {
		throw new InvalidArgumentException('Invalid station renewal certificate.');
	}
	$fingerprint = strtoupper(openssl_x509_fingerprint($certificate, 'sha256'));
	$payload = "kontrol-id-renew-v1\n" . $hostname . "\n" . $fqdn . "\n" .
		$metadata['registered_id'] . "\n" . $metadata['station_comment'] . "\n" . $challenge . "\n" . $timestamp . "\n" . $nonce;
	if (@openssl_verify($payload, $signature, $certificate, OPENSSL_ALGO_SHA256) !== 1) {
		throw new InvalidArgumentException('Station renewal could not be authenticated.');
	}
	$stmt = $db->prepare('SELECT 1 FROM endpoints WHERE cert_sha256=:fingerprint AND hostname=:hostname AND revoked=0');
	$stmt->bindValue(':fingerprint', $fingerprint, SQLITE3_TEXT);
	$stmt->bindValue(':hostname', $certificate_hostname, SQLITE3_TEXT);
	$result = $stmt->execute();
	$found = $result && $result->fetchArray(SQLITE3_NUM);
	if ($result) { $result->finalize(); }
	// A stale local certificate after a server-side removal is a new enrollment.
	return $found ? $fingerprint : '';
}

/* Caller holds BEGIN IMMEDIATE. Duplicate detection and replacement therefore
 * cannot race with another registration. The unique index remains authoritative. */
function kontrol_id_station_store(SQLite3 $db, array $station, $previous_fingerprint = '') {
	if (kontrol_id_station_id_in_use($db, $station['registered_id'], $previous_fingerprint)) {
		throw new DomainException('Este ID já está em uso por outra estação.');
	}
	$old_ips = array($station['ip']);
	if ($previous_fingerprint !== '') {
		$stmt = $db->prepare('SELECT ip FROM endpoints WHERE cert_sha256=:fingerprint AND revoked=0');
		$stmt->bindValue(':fingerprint', $previous_fingerprint, SQLITE3_TEXT);
		$result = $stmt->execute();
		$previous = $result ? $result->fetchArray(SQLITE3_ASSOC) : false;
		if ($result) { $result->finalize(); }
		if (!$previous) { throw new DomainException('O cadastro anterior mudou. Autorize novamente a estação.'); }
		$old_ips[] = $previous['ip'];
		$stmt = $db->prepare('DELETE FROM endpoints WHERE cert_sha256=:fingerprint');
		$stmt->bindValue(':fingerprint', $previous_fingerprint, SQLITE3_TEXT);
		if (!$stmt->execute()) { throw new RuntimeException('Unable to renew station enrollment.'); }
	}
	$stmt = $db->prepare("UPDATE endpoints SET ip='' WHERE ip=:ip AND cert_sha256<>:fingerprint");
	$stmt->bindValue(':ip', $station['ip'], SQLITE3_TEXT);
	$stmt->bindValue(':fingerprint', $station['cert_sha256'], SQLITE3_TEXT);
	if (!$stmt->execute()) { throw new RuntimeException('Unable to update station IP binding.'); }
	$stmt = $db->prepare('INSERT INTO endpoints(cert_sha256,ip,hostname,fqdn,enrolled_at,last_seen,revoked,registered_id,station_comment,cert_until) ' .
		'VALUES(:cert_sha256,:ip,:hostname,:fqdn,:enrolled_at,0,0,:registered_id,:station_comment,:until)');
	foreach (array('cert_sha256','ip','hostname','fqdn','registered_id','station_comment') as $field) {
		$stmt->bindValue(':' . $field, $station[$field], SQLITE3_TEXT);
	}
	$stmt->bindValue(':enrolled_at', time(), SQLITE3_INTEGER);
	$stmt->bindValue(':until', (int)($station['cert_until'] ?? 0), SQLITE3_INTEGER);
	if (!$stmt->execute()) { throw new RuntimeException('Unable to store station enrollment.'); }
	foreach (array_unique($old_ips) as $ip) {
		if ($ip === '') { continue; }
		foreach (array('identities','portal_sessions') as $table) {
			$stmt = $db->prepare('DELETE FROM ' . $table . ' WHERE ip=:ip');
			$stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
			if (!$stmt->execute()) { throw new RuntimeException('Unable to invalidate station identity cache.'); }
		}
	}
}

function kontrol_id_station_current_metadata(SQLite3 $db) {
	$records = array();
	$result = $db->query("SELECT cert_sha256,hostname,fqdn,registered_id,station_comment,cert_until FROM endpoints WHERE revoked=0 AND (registered_id<>'' OR station_comment<>'' OR cert_until>0) ORDER BY cert_sha256");
	while ($result && ($row = $result->fetchArray(SQLITE3_ASSOC))) { $records[] = $row; }
	if ($result) { $result->finalize(); }
	return $records;
}

function kontrol_id_station_save_metadata(SQLite3 $db) {
	config_set_path('installedpackages/kontrolidstations/config', kontrol_id_station_current_metadata($db));
}

function kontrol_id_station_change_lock() {
	$key = lock('kontrol-id-stations', LOCK_EX);
	if (!isset($key)) { throw new RuntimeException('Station configuration is busy.'); }
	register_shutdown_function(function() use ($key) { unlock($key); });
}

function kontrol_id_station_configure_metadata() {
	$key = lock('kontrol-id-stations', LOCK_EX);
	if (!isset($key)) { throw new RuntimeException('Station configuration is busy.'); }
	try {
		// Read only this package's persisted records after the enrollment lock.
		// Preserve defaults/PKI changes already prepared in the caller's config.
		$xml = @simplexml_load_file(g_get('cf_conf_path') . '/config.xml', 'SimpleXMLElement', LIBXML_NONET);
		if ($xml === false) { throw new RuntimeException('Unable to read station identity configuration.'); }
		$records = array();
		foreach (($xml->installedpackages->kontrolidstations->config ?? array()) as $entry) {
			$row = array();
			foreach ($entry->children() as $field => $value) { $row[$field] = (string)$value; }
			if (!empty($row)) { $records[] = $row; }
		}
		$records = kontrol_id_station_validate_records($records);
		$db = new SQLite3(KONTROL_ID_DB);$db->busyTimeout(1000);
		try { kontrol_id_station_restore_metadata($db, $records); } finally { $db->close(); }
		config_set_path('installedpackages/kontrolidstations/config', $records);
	} finally { unlock($key); }
}

function kontrol_id_station_validate_records($records) {
	if ($records === '' || $records === null) { $records = array(); }
	if (!is_array($records)) { throw new InvalidArgumentException('Invalid station identity backup.'); }
	$ids = array();
	$fingerprints = array();
	$validated = array();
	foreach ($records as $row) {
		if (!is_array($row)) { throw new InvalidArgumentException('Invalid station identity backup.'); }
		$metadata = kontrol_id_station_identity_fields($row['registered_id'] ?? '', $row['station_comment'] ?? '');
		$fingerprint = strtoupper((string)($row['cert_sha256'] ?? ''));
		$hostname = strtolower((string)($row['hostname'] ?? ''));
		$fqdn = strtolower((string)($row['fqdn'] ?? ''));
		if (!preg_match('/^[A-F0-9]{64}$/D', $fingerprint) || !preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/D', $hostname) ||
			($fqdn !== '' && !preg_match('/^[a-z0-9][a-z0-9.-]{0,252}$/D', $fqdn)) || isset($fingerprints[$fingerprint]) ||
			($metadata['registered_id'] !== '' && isset($ids[$metadata['registered_id']]))) {
			throw new InvalidArgumentException('Invalid or duplicate station identity in backup.');
		}
		$fingerprints[$fingerprint] = true;
		$ids[$metadata['registered_id']] = true;
		$validated[] = array_merge($metadata, array('cert_sha256'=>$fingerprint,'hostname'=>$hostname,'fqdn'=>$fqdn,
			'cert_until'=>max(0,(int)($row['cert_until'] ?? 0))));
	}
	return $validated;
}

function kontrol_id_station_restore_metadata(SQLite3 $db, $records) {
	$records = kontrol_id_station_validate_records($records);
	$current = kontrol_id_station_validate_records(kontrol_id_station_current_metadata($db));
	$sort = function($a,$b) { return strcmp($a['cert_sha256'], $b['cert_sha256']); };
	usort($records,$sort);usort($current,$sort);
	if ($records === $current) { return; }
	if (!$db->exec('BEGIN IMMEDIATE')) { throw new RuntimeException('Station database is busy.'); }
	try {
		if (!$db->exec("UPDATE endpoints SET registered_id='',station_comment='',cert_until=0")) {
			throw new RuntimeException('Unable to prepare station identity restore.');
		}
		foreach ($records as $row) {
			$metadata = kontrol_id_station_identity_fields($row['registered_id'] ?? '', $row['station_comment'] ?? '');
			$fingerprint = strtoupper($row['cert_sha256'] ?? '');
			$hostname = strtolower($row['hostname'] ?? '');
			$fqdn = strtolower($row['fqdn'] ?? '');
			if (!preg_match('/^[A-F0-9]{64}$/D', $fingerprint) || !preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/D', $hostname) ||
				($fqdn !== '' && !preg_match('/^[a-z0-9][a-z0-9.-]{0,252}$/D', $fqdn))) {
				throw new InvalidArgumentException('Invalid station identity backup.');
			}
			$stmt = $db->prepare("INSERT INTO endpoints(cert_sha256,ip,hostname,fqdn,enrolled_at,registered_id,station_comment,cert_until) VALUES(:fp,'',:hostname,:fqdn,:now,:id,:comment,:until) " .
				'ON CONFLICT(cert_sha256) DO UPDATE SET registered_id=excluded.registered_id,station_comment=excluded.station_comment,cert_until=excluded.cert_until');
			foreach (array(':fp'=>$fingerprint,':hostname'=>$hostname,':fqdn'=>$fqdn,':id'=>$metadata['registered_id'],':comment'=>$metadata['station_comment']) as $key=>$value) { $stmt->bindValue($key,$value,SQLITE3_TEXT); }
			$stmt->bindValue(':now',time(),SQLITE3_INTEGER);
			$stmt->bindValue(':until',$row['cert_until'],SQLITE3_INTEGER);
			if (!$stmt->execute()) { throw new RuntimeException('Unable to restore station identity metadata.'); }
		}
		if (!$db->exec('DELETE FROM identities') || !$db->exec('COMMIT')) {
			throw new RuntimeException('Unable to commit station identity restore.');
		}
	} catch (Throwable $error) { $db->exec('ROLLBACK'); throw $error; }
}
