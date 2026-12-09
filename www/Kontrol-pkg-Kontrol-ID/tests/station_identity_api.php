<?php
/* Explicitly invoked on DEV. Credentials arrive on stdin, never argv or disk. */
$test_credentials=json_decode(stream_get_contents(STDIN),true);
$test_root=$argv[1]??'';
if(!is_array($test_credentials)||!is_dir($test_root)){exit(2);}
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
$test_suffix=bin2hex(random_bytes(3));
$test_created=array();
function api_check($ok,$message){if(!$ok){throw new RuntimeException($message);}echo "PASS {$message}\n";}
function api_call($path,array $request){
	$handle=curl_init('https://192.168.1.1/'.$path);
	curl_setopt_array($handle,array(CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>json_encode($request),
		CURLOPT_HTTPHEADER=>array('Content-Type: application/json'),CURLOPT_RETURNTRANSFER=>true,
		CURLOPT_CAINFO=>KONTROL_ID_CA_FILE,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
		CURLOPT_PROXY=>'',CURLOPT_TIMEOUT=>20));
	$body=curl_exec($handle);$status=curl_getinfo($handle,CURLINFO_RESPONSE_CODE);
	$error=curl_error($handle);curl_close($handle);
	if($body===false){throw new RuntimeException('API TLS/transport failed: '.$error);}
	return array($status,json_decode($body,true));
}
function api_authorize($host,$id,$comment,$renewal=array(),$valid_password=true){
	global $test_credentials;
	$verifier=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$challenge=rtrim(strtr(base64_encode(hash('sha256',$verifier,true)),'+/','-_'),'=');
	$request=array('username'=>$test_credentials['username'],'password'=>$valid_password?$test_credentials['password']:'deliberately-invalid-test-password',
		'hostname'=>$host,'fqdn'=>'','codeChallenge'=>$challenge,'registeredId'=>$id,'stationComment'=>$comment);
	if($renewal){
		$time=time();$nonce=base64_encode(random_bytes(32));
		$payload="kontrol-id-renew-v1\n{$host}\n\n".strtolower(trim($id))."\n".trim($comment)."\n{$challenge}\n{$time}\n{$nonce}";
		openssl_sign($payload,$signature,$renewal['key'],OPENSSL_ALGO_SHA256);
		$request+=array('renewalCertificate'=>$renewal['certificate'],'renewalSignature'=>base64_encode($signature),'renewalTimestamp'=>$time,'renewalNonce'=>$nonce);
	}
	list($status,$response)=api_call('kontrol_id_api_authorize.php',$request);
	unset($request['password']);
	return array($status,$response,$verifier);
}
function api_enroll($host,$id,$comment,array $authorization){
	global $test_created;
	$key=openssl_pkey_new(array('private_key_bits'=>2048));
	$csr=openssl_csr_new(array('commonName'=>$host),$key);openssl_csr_export($csr,$pem);
	list($status,$response)=api_call('kontrol_id_enrollment.php',array('authorizationCode'=>$authorization[1]['authorizationCode'],
		'codeVerifier'=>$authorization[2],'hostname'=>$host,'fqdn'=>'','csr'=>$pem,'twoPhaseRenewal'=>true,'registeredId'=>$id,'stationComment'=>$comment));
	if($status===200){$test_created[]=$response['serverCertificateSha256'];}
	return array($status,$response,$key);
}
try{
	$host='kid-idtest-'.$test_suffix.'a';$id='qa.'.$test_suffix.'.alexandre';$comment='PC de vendas diretas mezanino';
	$authorization=api_authorize($host,strtoupper($id),$comment);
	api_check($authorization[0]===200,'administrator authorizes normalized ID');
	$station=api_enroll($host,$id,$comment,$authorization);
	api_check($station[0]===200&&$station[1]['registeredId']===$id&&$station[1]['stationComment']===$comment,'enrollment persists ID and one-line comment');
	$duplicate=api_authorize('kid-idtest-'.$test_suffix.'b',strtoupper($id),'other station');
	api_check($duplicate[0]===409&&($duplicate[1]['errorCode']??'')==='registered_id_in_use','duplicate ID rejected before provisioning');
	$wrong=api_authorize('kid-idtest-'.$test_suffix.'b',$id,'',array(),false);
	api_check($wrong[0]===401,'invalid administrator cannot enumerate registered IDs');
	$bad=api_authorize('kid-idtest-'.$test_suffix.'b','invalid id',"two\nlines");
	api_check($bad[0]===400,'API rejects invalid identity fields');
	$race_id='qa.'.$test_suffix.'.race';
	$race_a=api_authorize('kid-idtest-'.$test_suffix.'c',$race_id,'first');
	$race_b=api_authorize('kid-idtest-'.$test_suffix.'d',$race_id,'second');
	api_check($race_a[0]===200&&$race_b[0]===200,'two pending authorizations may precede registration');
	$winner=api_enroll('kid-idtest-'.$test_suffix.'c',$race_id,'first',$race_a);
	$loser=api_enroll('kid-idtest-'.$test_suffix.'d',$race_id,'second',$race_b);
	api_check($winner[0]===200&&$loser[0]===409,'late duplicate rejected atomically at enrollment');
	$renew=api_authorize($host,$id,'PC de vendas atualizado',array('certificate'=>$station[1]['serverCertificatePem'],'key'=>$station[2]));
	api_check($renew[0]===200,'same station can authorize certificate renewal');
	$renewed=api_enroll($host,$id,'PC de vendas atualizado',$renew);
	api_check($renewed[0]===200&&$renewed[1]['serverCertificateSha256']!==$station[1]['serverCertificateSha256']&&!empty($renewed[1]['renewalToken']),'renewal staged for WinRM validation');
	$db=new SQLite3(KONTROL_ID_DB,SQLITE3_OPEN_READONLY);
	api_check($db->querySingle("SELECT cert_sha256 FROM endpoints WHERE cert_sha256='".$station[1]['serverCertificateSha256']."'")===$station[1]['serverCertificateSha256'],'old credential remains active before confirmation');
	$stmt=$db->prepare('SELECT COUNT(*) FROM endpoints WHERE registered_id=:id');$stmt->bindValue(':id',$id,SQLITE3_TEXT);
	api_check((int)$stmt->execute()->fetchArray(SQLITE3_NUM)[0]===1,'renewal leaves one active owner');$db->close();
	$tamper_auth=api_authorize('kid-idtest-'.$test_suffix.'e','qa.'.$test_suffix.'.bound','bound metadata');
	$tamper=api_enroll('kid-idtest-'.$test_suffix.'e','qa.'.$test_suffix.'.changed','bound metadata',$tamper_auth);
	api_check($tamper[0]===400,'enrollment cannot change administrator-authorized metadata');
	$legacy_auth=api_authorize('kid-idtest-'.$test_suffix.'f','','');
	$legacy=api_enroll('kid-idtest-'.$test_suffix.'f','','',$legacy_auth);
	api_check($legacy[0]===200&&$legacy[1]['registeredId']==='','stations without administrative ID retain legacy behavior');
	file_put_contents($test_root.'/mock-certificate.pem',$station[1]['serverCertificatePem']);
	openssl_pkey_export($station[2],$test_private_key);file_put_contents($test_root.'/mock-key.pem',$test_private_key);unset($test_private_key);
	file_put_contents($test_root.'/mock-fixture.json',json_encode(array('hostname'=>$host,'id'=>$id,'fingerprint'=>$station[1]['serverCertificateSha256'])));
	echo "API station identity tests passed.\n";
}catch(Throwable $error){echo 'FAIL '.$error->getMessage()."\n";exit(1);}
finally{$test_existing=is_file($test_root.'/created-fingerprints.json')?json_decode(file_get_contents($test_root.'/created-fingerprints.json'),true):array();file_put_contents($test_root.'/created-fingerprints.json',json_encode(array_values(array_unique(array_merge((array)$test_existing,$test_created)))));unset($test_credentials);}
