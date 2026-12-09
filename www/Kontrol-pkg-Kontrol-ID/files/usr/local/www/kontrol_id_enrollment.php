<?php

$nocsrf = true;
require_once('config.inc');
require_once('/usr/local/pkg/kontrol_id.inc');

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function kontrol_id_api_response($status, $payload) {
	http_response_code($status);
	echo json_encode($payload, JSON_UNESCAPED_SLASHES);
	exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
	kontrol_id_api_response(405, array('ok' => false, 'error' => 'POST required'));
}
if (empty($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off') {
	kontrol_id_api_response(400, array('ok' => false, 'error' => 'HTTPS is required'));
}

$body = file_get_contents('php://input');
if (strlen($body) > 65536) {
	kontrol_id_api_response(413, array('ok' => false, 'error' => 'Request is too large'));
}
$request = json_decode($body, true);
if (!is_array($request)) {
	kontrol_id_api_response(400, array('ok' => false, 'error' => 'Invalid JSON'));
}

$remote_ip = $_SERVER['REMOTE_ADDR'] ?? '';
if (filter_var($remote_ip, FILTER_VALIDATE_IP) === false) {
	kontrol_id_api_response(400, array('ok' => false, 'error' => 'Invalid source address'));
}
kontrol_id_ensure_storage();
$db = new SQLite3(KONTROL_ID_DB);
$db->busyTimeout(1000);
if (isset($request['confirmRenewal'])) {
	try {
		$changed = kontrol_id_station_confirm($db, $request['confirmRenewal'], $remote_ip,
			'kontrol_id_verify_winrm', static function() {
				kontrol_id_station_change_lock();
				config_read_file(true, false);
			});
		if ($changed) {
			kontrol_id_station_save_metadata($db);
			write_config('Kontrol-ID verified the renewed station certificate via WinRM: ' . $remote_ip);
		}
		kontrol_id_api_response(200, ['ok'=>true,'confirmed'=>true]);
	} catch (DomainException $error) {
		kontrol_id_api_response(409, ['ok'=>false,'errorCode'=>'renewal_not_confirmed',
			'error'=>'Não foi possível validar o novo certificado pelo WinRM. Verifique a inscrição e a conectividade.']);
	} catch (Throwable $error) {
		kontrol_id_api_response(503, ['ok'=>false,'error'=>'Não foi possível confirmar a renovação.']);
	}
}
$hostname = strtolower(trim($request['hostname'] ?? ''));
$fqdn = strtolower(trim($request['fqdn'] ?? ''));
if (!preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/', $hostname)) {
	kontrol_id_api_response(400, array('ok' => false, 'error' => 'Invalid hostname'));
}
if (!empty($fqdn) && !preg_match('/^[a-z0-9][a-z0-9.-]{0,252}$/', $fqdn)) {
	kontrol_id_api_response(400, array('ok' => false, 'error' => 'Invalid FQDN'));
}

$cutoff = time() - 300;
$stmt = $db->prepare('SELECT COUNT(*) FROM auth_attempts WHERE ip=:ip AND attempted_at>:cutoff AND success=0');
$stmt->bindValue(':ip', $remote_ip, SQLITE3_TEXT);
$stmt->bindValue(':cutoff', $cutoff, SQLITE3_INTEGER);
$failures = (int)$stmt->execute()->fetchArray(SQLITE3_NUM)[0];
if ($failures >= 10) {
	$db->close();
	kontrol_id_api_response(429, array('ok' => false, 'error' => 'Too many enrollment attempts'));
}

$valid_authorization = false;
$legacy_token = false;
$metadata = array('registered_id' => '', 'station_comment' => '');
$previous_fingerprint = '';
$authorization_code = trim($request['authorizationCode'] ?? '');
$code_verifier = trim($request['codeVerifier'] ?? '');
if ($authorization_code !== '' || $code_verifier !== '') {
	if (preg_match('/^[A-Za-z0-9_-]{43}$/', $authorization_code) &&
		preg_match('/^[A-Za-z0-9_-]{43,128}$/', $code_verifier)) {
		$code_hash = hash('sha256', $authorization_code);
		$challenge = rtrim(strtr(base64_encode(hash('sha256', $code_verifier, true)), '+/', '-_'), '=');
		$stmt = $db->prepare('SELECT pkce_challenge,hostname,fqdn,expires_at,consumed,registered_id,station_comment,previous_fingerprint ' .
			'FROM enrollment_authorizations WHERE code_hash=:code_hash LIMIT 1');
		$stmt->bindValue(':code_hash', $code_hash, SQLITE3_TEXT);
		$result = $stmt->execute();
		$authorization = $result ? $result->fetchArray(SQLITE3_ASSOC) : false;
		if (is_array($authorization) && !(int)$authorization['consumed'] &&
			(int)$authorization['expires_at'] >= time() &&
			hash_equals($authorization['pkce_challenge'], $challenge) &&
			hash_equals($authorization['hostname'], $hostname) &&
			hash_equals($authorization['fqdn'], $fqdn)) {
			$stmt = $db->prepare('UPDATE enrollment_authorizations SET consumed=1 ' .
				'WHERE code_hash=:code_hash AND consumed=0 AND expires_at>=:now');
			$stmt->bindValue(':code_hash', $code_hash, SQLITE3_TEXT);
			$stmt->bindValue(':now', time(), SQLITE3_INTEGER);
			$stmt->execute();
			$valid_authorization = ($db->changes() === 1);
			if ($valid_authorization) {
				$metadata = kontrol_id_station_identity_fields($authorization['registered_id'], $authorization['station_comment']);
				$previous_fingerprint = $authorization['previous_fingerprint'];
			}
		}
	}
} else {
	$legacy_token = kontrol_id_token_valid($request['token'] ?? '');
	$valid_authorization = $legacy_token;
}
$attempt = $db->prepare('INSERT INTO auth_attempts(ip,attempted_at,success) VALUES(:ip,:now,:success)');
$attempt->bindValue(':ip', $remote_ip, SQLITE3_TEXT);
$attempt->bindValue(':now', time(), SQLITE3_INTEGER);
$attempt->bindValue(':success', $valid_authorization ? 1 : 0, SQLITE3_INTEGER);
$attempt->execute();
if (!$valid_authorization) {
	$db->close();
	kontrol_id_api_response(403, array('ok' => false, 'error' => 'Invalid or expired enrollment authorization'));
}
if ($legacy_token && (!empty($request['registeredId']) || !empty($request['stationComment']))) {
	$db->close();
	kontrol_id_api_response(403, array('ok' => false, 'error' => 'Station identity requires administrator authorization.'));
}
if (!$legacy_token && (isset($request['registeredId']) || isset($request['stationComment']))) {
	try {
		$requested_metadata = kontrol_id_station_identity_fields($request['registeredId'] ?? '', $request['stationComment'] ?? '');
		if ($requested_metadata !== $metadata) { throw new InvalidArgumentException('Enrollment metadata does not match authorization.'); }
	} catch (InvalidArgumentException $error) {
		$db->close();
		kontrol_id_api_response(400, array('ok' => false, 'error' => $error->getMessage()));
	}
}

if ($previous_fingerprint !== '' && ($request['twoPhaseRenewal'] ?? false) !== true) {
	kontrol_id_api_response(409, ['ok'=>false,'error'=>'Baixe o Provisioner atualizado para renovar o certificado.']);
}
if (($request['renewOnly'] ?? false) && $previous_fingerprint === '') {
	kontrol_id_api_response(409, ['ok'=>false,'error'=>'Inscrição indisponível. Autorize um novo cadastro.']);
}
$csr_pem = $request['csr'] ?? '';
if (!is_string($csr_pem) || strlen($csr_pem) > 32768 || strpos($csr_pem, 'CERTIFICATE REQUEST') === false) {
	$db->close();
	kontrol_id_api_response(400, array('ok' => false, 'error' => 'Invalid certificate request'));
}
$subject = openssl_csr_get_subject($csr_pem, true);
if (!is_array($subject) || strcasecmp($subject['CN'] ?? '', $hostname) !== 0) {
	$db->close();
	kontrol_id_api_response(400, array('ok' => false, 'error' => 'CSR common name does not match hostname'));
}

kontrol_id_station_change_lock();
config_read_file(true, false);
$settings = kontrol_id_get_settings();
$ca_lookup = lookup_ca($settings['ca_ref']);
$ca = kontrol_id_extract_item($ca_lookup);
if (empty($ca['crt']) || empty($ca['prv'])) {
	$db->close();
	kontrol_id_api_response(500, array('ok' => false, 'error' => 'Kontrol-ID CA is unavailable'));
}
$san = array('DNS:' . $hostname);
if (!empty($fqdn) && $fqdn !== $hostname) {
	$san[] = 'DNS:' . $fqdn;
}
$san[] = 'IP:' . $remote_ip;
try { $days = kontrol_id_winrm_lifetime($ca); }
catch (Throwable $e) {
	kontrol_id_api_response(503, ['ok'=>false,'error'=>'Verifique a validade da CA do Kontrol-ID.']);
}
$certificate = csr_sign($csr_pem, $ca, $days, 'server', implode(', ', $san), 'sha256');
if (empty($certificate) || ($until = (int)(openssl_x509_parse($certificate)['validTo_time_t'] ?? 0)) <= time() ||
	$until > kontrol_id_cert_expiry($ca)) {
	$db->close();
	kontrol_id_api_response(500, array('ok' => false, 'error' => 'Unable to sign station certificate'));
}
if (is_array($ca_lookup) && isset($ca_lookup['idx'])) {
	config_set_path('ca/' . $ca_lookup['idx'], $ca);
}

$client = kontrol_id_extract_item(lookup_cert($settings['client_cert_ref']));
if (empty($client['crt'])) {
	$db->close();
	kontrol_id_api_response(500, array('ok' => false, 'error' => 'Kontrol-ID client certificate is unavailable'));
}

$renewal_token = '';
$setup_token = '';
$cert_sha256 = strtoupper(openssl_x509_fingerprint($certificate, 'sha256'));
try {
	if (!$db->exec('BEGIN IMMEDIATE')) { throw new RuntimeException('Station database is busy.'); }
	$station = array_merge($metadata, [
		'cert_sha256'=>$cert_sha256,'ip'=>$remote_ip,'hostname'=>$hostname,'fqdn'=>$fqdn,'cert_until'=>$until
	]);
	if ($previous_fingerprint !== '') {
		$renewal_token = kontrol_id_station_stage($db, $previous_fingerprint, $station);
	} else {
		kontrol_id_station_store($db, $station);
		if (!$legacy_token && ($request['verifySetup'] ?? false) === true) {
			$setup_token = kontrol_id_station_stage($db, $cert_sha256, $station);
		}
	}
	if (!$db->exec('COMMIT')) { throw new RuntimeException('Cannot commit station data.'); }
	if ($renewal_token === '') { kontrol_id_station_save_metadata($db); }
} catch (DomainException $error) {
	$db->exec('ROLLBACK');
	$db->close();
	kontrol_id_api_response(409, array('ok' => false, 'errorCode' =>
		$error->getMessage() === 'Este ID já está em uso por outra estação.' ? 'registered_id_in_use' : 'station_enrollment_changed',
		'error' => $error->getMessage()));
} catch (Throwable $error) {
	$db->exec('ROLLBACK');
	$db->close();
	kontrol_id_api_response(503, array('ok' => false, 'error' => 'Unable to store station enrollment.'));
}
$db->close();

if ($legacy_token) {
	kontrol_id_consume_token();
}
write_config(($renewal_token === '' ? 'Kontrol-ID station enrolled: ' : 'Kontrol-ID station certificate issued, pending WinRM verification: ') . $hostname . ' (' . $remote_ip . ')');

$client_parsed = openssl_x509_parse(base64_decode($client['crt']));
$client_cn = $client_parsed['subject']['CN'] ?? '';
if (empty($client_cn)) {
	kontrol_id_api_response(500, array('ok' => false, 'error' => 'Kontrol-ID client certificate subject is invalid'));
}
$client_subject = '*';
$ca_pem = base64_decode($ca['crt']);
$issuer_thumbprint = strtoupper(openssl_x509_fingerprint($ca_pem, 'sha1'));

kontrol_id_api_response(200, array(
	'ok' => true,
	'registeredId' => $metadata['registered_id'],
	'stationComment' => $metadata['station_comment'],
	'caPem' => $ca_pem,
	'serverCertificatePem' => $certificate,
	'renewalToken' => $renewal_token,
	'setupVerificationToken' => $setup_token,
	'certificateExpiresAt' => $until,
	'serverCertificateSha256' => $cert_sha256,
	'clientCertificateSubject' => $client_subject,
	'clientCertificateIssuerThumbprint' => $issuer_thumbprint,
	'localAccount' => 'KontrolIdentity',
	'winrmPort' => (int)$settings['winrm_port'],
	'resourceUri' => '*'
));

?>
