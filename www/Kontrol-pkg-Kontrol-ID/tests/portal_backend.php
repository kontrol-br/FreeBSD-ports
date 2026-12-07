<?php
require_once __DIR__ . '/../files/usr/local/pkg/kontrol_id_access.inc';

function config_get_path($path, $default) {
	if ($path !== 'system/user') { throw new RuntimeException($path); }
	return [['name'=>'Visitor'], ['name'=>'Locked', 'disabled'=>'yes']];
}

function auth_get_authserver($name) {
	global $lookups;
	$lookups[] = $name;
	return match ($name) {
		'Local Database' => ['name'=>$name, 'type'=>'Local Auth'],
		'Directory' => ['name'=>$name, 'type'=>'ldap'],
		default => null
	};
}

// A name reserved locally must never even look up the LDAP provider.
foreach ([
	['local','Directory','visitor','Local Database','Visitor'],
	['local','Directory','alice','Local Database','alice'],
	['ad','Directory','Visitor','Directory','Visitor'],
	['local_ad','Directory','VISITOR','Local Database','Visitor'],
	['local_ad','Directory','locked','Local Database','Locked'],
	['local_ad','Directory','alice','Directory','alice'],
	['local_ad','Directory','CORP\\Visitor','Directory','Visitor'],
	['local_ad','Directory','Visitor@corp.test','Directory','Visitor@corp.test'],
	['local_ad','Offline','Visitor','Local Database','Visitor'],
	['single','Directory','Visitor','Directory','Visitor'],
	['single','Local Database','Visitor','Local Database','Visitor']
] as [$mode,$server,$login,$expected,$account]) {
	$lookups = [];
	$cfg = kontrol_id_portal_backend(['portal_auth_mode'=>$mode,'auth_server'=>$server], $login, $username);
	if (($cfg['name'] ?? null) !== $expected || $username !== $account || $lookups !== [$expected]) {
		throw new RuntimeException("Wrong provider or username for {$mode} / {$login}");
	}
}
foreach (['ad','local_ad','invalid'] as $mode) {
	if (kontrol_id_portal_backend(['portal_auth_mode'=>$mode,'auth_server'=>'Local Database'], 'alice', $username)) {
		throw new RuntimeException("Accepted a local provider for an unroutable login in {$mode}");
	}
}
foreach ([
	[[], 'local'],
	[['auth_server'=>'Directory'], 'ad'],
	[['portal_auth_mode'=>'single','auth_server'=>'Directory'], 'ad'],
	[['portal_auth_mode'=>'local','auth_server'=>'Directory'], 'local'],
	[['portal_auth_mode'=>'local_ad','auth_server'=>'Directory'], 'local_ad']
] as [$settings,$expected]) {
	if (kontrol_id_portal_mode($settings) !== $expected) { throw new RuntimeException('Portal mode migration failed'); }
}
foreach (['CORP\\', '@corp.test', 'a@b@c', 'CORP\\a@b', "ab\ncd"] as $login) {
	if (kontrol_id_portal_backend(['portal_auth_mode'=>'local_ad','auth_server'=>'Directory'], $login, $username)) {
		throw new RuntimeException('Malformed qualified login was accepted');
	}
}
echo "Portal backend selection passed\n";
