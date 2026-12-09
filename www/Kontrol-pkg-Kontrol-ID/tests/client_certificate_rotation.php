<?php
/* Standalone PKI test. Generate disposable keys in memory. Never load config.inc. */
require_once __DIR__.'/../files/usr/local/pkg/kontrol_id_certificates.inc';
$directory = sys_get_temp_dir().'/kid-pki-'.bin2hex(random_bytes(8));
umask(0077);
mkdir($directory,0700);
define('KONTROL_ID_CLIENT_CERT',$directory.'/test.crt');
define('KONTROL_ID_CLIENT_KEY',$directory.'/test.key');
function verify_rotation($ok,$what) {
	if (!$ok) { throw new RuntimeException($what); }
	echo 'PASS '.$what."\n";
}
function lookup_ca($s) { return $GLOBALS['ca']; }
function lookup_cert($s) { return $GLOBALS['entry']; }
function config_get_path($s,$default) { return [$GLOBALS['entry']]; }
function config_set_path($path,$entry) {
	if ($path !== 'cert/0') { throw new RuntimeException('wrong config path'); }
	$GLOBALS['entry']=$entry;
}
function kontrol_id_extract_item($item) { return $item; }
function kontrol_id_certificate_matches_ca($item,$ca) {
	return openssl_x509_verify(base64_decode($item['crt']),openssl_pkey_get_public(base64_decode($ca['crt'])))===1;
}
function cert_create(&$entry,$ref,$bits,$days,$dn,$type,$hash) {
	global $ca;
	$key=openssl_pkey_new(['private_key_bits'=>(int)$bits]);
	$csr=openssl_csr_new($dn,$key);
	$cert=openssl_csr_sign($csr,base64_decode($ca['crt']),base64_decode($ca['prv']),$days, ['digest_alg'=>$hash], random_int(1,99999));
	openssl_x509_export($cert,$pem);
	openssl_pkey_export($key,$private);
	$entry+=['crt'=>base64_encode($pem),'prv'=>base64_encode($private),'caref'=>$ref,'type'=>$type];
	return true;
}
function kontrol_id_write_pki() {
	global $entry;
	file_put_contents(KONTROL_ID_CLIENT_CERT,base64_decode($entry['crt']));
	file_put_contents(KONTROL_ID_CLIENT_KEY,base64_decode($entry['prv']));
}
function write_config($message) { return !$GLOBALS['simulate_failure']; }
try {
	$key=openssl_pkey_new(['private_key_bits'=>2048]);
	$csr=openssl_csr_new(['commonName'=>'Temporary CA'],$key);
	openssl_x509_export(openssl_csr_sign($csr,null,$key,7300),$pem);
	openssl_pkey_export($key,$private);
	$ca=['refid'=>'ca','crt'=>base64_encode($pem),'prv'=>base64_encode($private)];
	$entry=['refid'=>'existing','descr'=>'Kontrol-ID WinRM Client'];
	$settings=['ca_ref'=>'ca','client_cert_ref'=>'existing'];
	cert_create($entry,'ca',2048,45,['organizationName'=>'Kontrol','organizationalUnitName'=>'Kontrol-ID',
		'commonName'=>'Kontrol-ID-WinRM-Client'],'user','sha256');
	$original=$entry;
	$simulate_failure=true;
	try { kontrol_id_rotate_winrm_client($settings); throw new LogicException('failure was ignored'); }
	catch (RuntimeException $e) {
		verify_rotation($entry===$original && file_get_contents(KONTROL_ID_CLIENT_CERT)===base64_decode($original['crt']),'old runtime restored on save failure');
	}
	$simulate_failure=false;
	verify_rotation(kontrol_id_rotate_winrm_client($settings),'rotate within 180 days');
	verify_rotation($entry['refid']==='existing' && $entry['prv']!==$original['prv'] &&
		kontrol_id_cert_expiry($entry)>time()+3649*86400 && kontrol_id_certificate_matches_ca($entry,$ca),'same issuer and reference, new key and ten years');
	verify_rotation(!kontrol_id_rotate_winrm_client($settings),'daily check does not rotate twice');
	$entry=$original;
	$entry['descr']='External certificate';
	verify_rotation(!kontrol_id_rotate_winrm_client($settings),'preserve unrelated certificate');
} finally {
	foreach ([KONTROL_ID_CLIENT_CERT,KONTROL_ID_CLIENT_KEY] as $path) { if (is_file($path)) { unlink($path); } }
	rmdir($directory);
}
