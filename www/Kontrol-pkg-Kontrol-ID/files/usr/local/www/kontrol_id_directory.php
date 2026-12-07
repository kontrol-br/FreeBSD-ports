<?php
require_once('guiconfig.inc');
require_once('/usr/local/pkg/kontrol_id.inc');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
	header('Allow: POST'); http_response_code(405); exit;
}
try {
	foreach (['server','parent','query','cursor'] as $field) {
		if (!is_string($_POST[$field] ?? '') || strlen($_POST[$field] ?? '') > 4096) {
			throw new InvalidArgumentException('Invalid directory request.');
		}
	}
	$cfg = auth_get_authserver($_POST['server'] ?? '');
	if (($cfg['type'] ?? '') !== 'ldap') { throw new InvalidArgumentException('Select an LDAP authentication server.'); }
	$page = kontrol_id_directory_page($cfg, $_POST['parent'] ?? '', trim($_POST['query'] ?? ''), $_POST['cursor'] ?? '');
	echo json_encode($page, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
} catch (Throwable $e) {
	http_response_code($e instanceof InvalidArgumentException ? 400 : 502);
	echo json_encode(['error'=>($e instanceof InvalidArgumentException || $e instanceof RuntimeException)
		? $e->getMessage() : 'Directory lookup failed. Verify the selected authentication server.']);
}
