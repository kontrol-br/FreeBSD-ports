<?php
/* Isolated database/crypto regressions; never loads the appliance config. */
require_once __DIR__ . '/../files/usr/local/pkg/kontrol_id_station_identity.inc';
function config_set_path($path, $value) { $GLOBALS['test_snapshot'] = $value; }
function check($ok, $message) { if (!$ok) { throw new RuntimeException($message); } echo "PASS {$message}\n"; }
function fixture_db() {
	$db = new SQLite3(':memory:');
	$db->exec("CREATE TABLE endpoints(cert_sha256 TEXT PRIMARY KEY,ip TEXT NOT NULL DEFAULT '',hostname TEXT NOT NULL,fqdn TEXT NOT NULL DEFAULT '',enrolled_at INTEGER NOT NULL,last_seen INTEGER NOT NULL DEFAULT 0,revoked INTEGER NOT NULL DEFAULT 0)");
	$db->exec('CREATE TABLE enrollment_authorizations(code_hash TEXT PRIMARY KEY)');
	$db->exec('CREATE TABLE identities(ip TEXT PRIMARY KEY)');
	$db->exec('CREATE TABLE portal_sessions(ip TEXT PRIMARY KEY)');
	kontrol_id_station_identity_schema($db);
	return $db;
}
$db = fixture_db();
$metadata = kontrol_id_station_identity_fields(' Alexandre.Costa ', 'PC de vendas diretas mezanino');
check($metadata['registered_id'] === 'alexandre.costa', 'ID canonicalization');
foreach (array(array('unknown',''),array('nome com espaço',''),array('valid.id',"duas\nlinhas"),array('valid.id',str_repeat('a',241))) as $invalid) {
	$rejected=false;try {kontrol_id_station_identity_fields($invalid[0],$invalid[1]);}catch(InvalidArgumentException $e){$rejected=true;}
	check($rejected,'invalid identity/comment rejected');
}
$key=openssl_pkey_new(array('private_key_bits'=>2048));
$csr=openssl_csr_new(array('commonName'=>'station-a'),$key);
$certificate=openssl_csr_sign($csr,null,$key,1);
openssl_x509_export($certificate,$pem);
$fingerprint=strtoupper(openssl_x509_fingerprint($certificate,'sha256'));
$station=array_merge($metadata,array('cert_sha256'=>$fingerprint,'ip'=>'192.0.2.11','hostname'=>'station-a','fqdn'=>'station-a.example.test'));
$db->exec('BEGIN IMMEDIATE');kontrol_id_station_store($db,$station);$db->exec('COMMIT');
check(kontrol_id_station_id_in_use($db,'ALEXANDRE.COSTA'), 'case-insensitive duplicate lookup');
$db->exec('BEGIN IMMEDIATE');$duplicate=false;
try{kontrol_id_station_store($db,array_merge($station,array('cert_sha256'=>str_repeat('B',64),'ip'=>'192.0.2.12')));}catch(DomainException $e){$duplicate=true;}$db->exec('ROLLBACK');
check($duplicate && $db->querySingle('SELECT COUNT(*) FROM endpoints')===1,'duplicate enrollment preserves original station');
$raw=@$db->exec("INSERT INTO endpoints(cert_sha256,hostname,enrolled_at,registered_id) VALUES('other','other',1,'ALEXANDRE.COSTA')");
check($raw===false,'database unique index independently rejects duplicates');
$challenge=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
$timestamp=time();$nonce=base64_encode(random_bytes(32));
$payload="kontrol-id-renew-v1\nstation-a\nstation-a.example.test\n".$metadata['registered_id']."\n".$metadata['station_comment']."\n{$challenge}\n{$timestamp}\n{$nonce}";
openssl_sign($payload,$signature,$key,OPENSSL_ALGO_SHA256);
$proof=array('renewalCertificate'=>$pem,'renewalSignature'=>base64_encode($signature),'renewalTimestamp'=>$timestamp,'renewalNonce'=>$nonce);
check(kontrol_id_station_renewal_proof($db,$proof,'station-a','station-a.example.test',$metadata,$challenge)===$fingerprint,'renewal proves existing private-key ownership');
$renamed_payload=str_replace("\nstation-a\nstation-a.example.test\n", "\nstation-renamed\nstation-renamed.example.test\n", $payload);
openssl_sign($renamed_payload,$renamed_signature,$key,OPENSSL_ALGO_SHA256);
check(kontrol_id_station_renewal_proof($db,array_merge($proof,array('renewalSignature'=>base64_encode($renamed_signature))),
	'station-renamed','station-renamed.example.test',$metadata,$challenge)===$fingerprint,'renamed station must still prove the old certificate key');
$rejected=false;try{kontrol_id_station_renewal_proof($db,$proof,'station-a','station-a.example.test',array_merge($metadata,array('registered_id'=>'someone.else')),$challenge);}catch(InvalidArgumentException $e){$rejected=true;}
check($rejected,'renewal proof binds the requested ID');
$db->exec('BEGIN IMMEDIATE');kontrol_id_station_store($db,array_merge($station,array('cert_sha256'=>str_repeat('C',64),'ip'=>'192.0.2.21')),$fingerprint);$db->exec('COMMIT');
check($db->querySingle('SELECT COUNT(*) FROM endpoints')===1 && $db->querySingle('SELECT cert_sha256 FROM endpoints')===str_repeat('C',64),'authenticated renewal replaces certificate without duplicating ID');
kontrol_id_station_save_metadata($db);
$restored=fixture_db();kontrol_id_station_restore_metadata($restored,$GLOBALS['test_snapshot']);
check($restored->querySingle('SELECT registered_id FROM endpoints')==='alexandre.costa' && $restored->querySingle('SELECT ip FROM endpoints')==='','backup restores identity without trusting stale IP');
$restored->exec("INSERT INTO identities(ip) VALUES('192.0.2.21')");
kontrol_id_station_restore_metadata($restored,$GLOBALS['test_snapshot']);
check($restored->querySingle('SELECT COUNT(*) FROM identities')===1,'unchanged metadata preserves the live identity cache');
$snapshot=$GLOBALS['test_snapshot'];$snapshot[]=array_merge($snapshot[0],array('cert_sha256'=>str_repeat('D',64)));
$rejected=false;try{kontrol_id_station_restore_metadata($restored,$snapshot);}catch(Throwable $e){$rejected=true;}
check($rejected && $restored->querySingle('SELECT COUNT(*) FROM endpoints')===1 && $restored->querySingle('SELECT registered_id FROM endpoints')==='alexandre.costa','duplicate backup rolls back atomically');
kontrol_id_station_identity_schema($db);
check($db->querySingle('SELECT station_comment FROM endpoints')===$metadata['station_comment'],'repeated migration preserves metadata');
kontrol_id_station_restore_metadata($restored, '');
check($restored->querySingle('SELECT registered_id FROM endpoints')==='', 'empty XML config nodes restore safely');
echo "Station identity tests passed.\n";
