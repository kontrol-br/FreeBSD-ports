<?php
/* DEV integration: reserve only the fixture's loopback IP, restore in finally. */
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
$root=realpath($argv[1]);$fixture=json_decode(file_get_contents($root.'/mock-fixture.json'),true);
$db=new SQLite3(KONTROL_ID_DB);$db->busyTimeout(1000);$process=null;$previous_ip=null;
try{
	if(!kontrol_id_endpoint_identity_mode(kontrol_id_get_settings())){throw new RuntimeException('DEV is not in an endpoint-identification mode.');}
	$stmt=$db->prepare("SELECT ip FROM endpoints WHERE cert_sha256=:fp");$stmt->bindValue(':fp',$fixture['fingerprint'],SQLITE3_TEXT);
	$row=$stmt->execute()->fetchArray(SQLITE3_ASSOC);if(!$row){throw new RuntimeException('Test enrollment missing.');}$previous_ip=$row['ip'];
	$other=$db->querySingle("SELECT cert_sha256 FROM endpoints WHERE ip='127.0.0.1'");
	if($other&&$other!==$fixture['fingerprint']){throw new RuntimeException('Loopback is already bound; refusing to change it.');}
	$process=proc_open(array(PHP_BINARY,__DIR__.'/mock_winrm.php',$root,'5986'),array(0=>array('pipe','r'),1=>array('pipe','w'),2=>array('file',$root.'/engine-mock-error.log','a')),$pipes);
	stream_set_timeout($pipes[1],5);if(trim(fgets($pipes[1]))!=='READY'){throw new RuntimeException('Local WinRM fixture did not start.');}
	$stmt=$db->prepare("UPDATE endpoints SET ip='127.0.0.1' WHERE cert_sha256=:fp");$stmt->bindValue(':fp',$fixture['fingerprint'],SQLITE3_TEXT);$stmt->execute();
	$db->exec("DELETE FROM identities WHERE ip='127.0.0.1'");
	$curl=curl_init('https://open.spotify.com/');
	curl_setopt_array($curl,array(CURLOPT_PROXY=>'http://192.168.1.1:3128',CURLOPT_NOPROXY=>'',CURLOPT_INTERFACE=>'127.0.0.1',
		CURLOPT_CAINFO=>KONTROL_ID_CA_FILE,CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>20,
		CURLOPT_USERAGENT=>'Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36',CURLOPT_PROXYHEADER=>array('User-Agent: Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36')));
	$body=curl_exec($curl);$code=curl_getinfo($curl,CURLINFO_RESPONSE_CODE);$verify=curl_getinfo($curl,CURLINFO_SSL_VERIFYRESULT);$error=curl_error($curl);curl_close($curl);
	if($body===false||$code!==200||$verify!==0||strpos($body,'Acesso bloqueado')===false){throw new RuntimeException('Proxy/TLS block page failed: '.$error);}
	$matched=false;for($attempt=0;$attempt<20&&!$matched;$attempt++){
		$handle=fopen('/var/log/kontrol-id/kontrol-id-access.log','r');fseek($handle,max(0,filesize('/var/log/kontrol-id/kontrol-id-access.log')-65536));
		while(($line=fgets($handle))!==false){$fields=explode(' ',trim($line),6);if(count($fields)>=5&&$fields[2]===$fixture['id']&&$fields[3]==='127.0.0.1'){$matched=true;break;}}fclose($handle);if(!$matched){usleep(100000);}
	}
	if(!$matched){throw new RuntimeException('Registered ID not found in native access log.');}
	echo "PASS actual explicit proxy validates endpoint and logs administrative ID\nPASS HTTPS block page and CA verification preserved\n";
}catch(Throwable $error){echo 'FAIL '.$error->getMessage()."\n";exit(1);}
finally{
	if($previous_ip!==null){$stmt=$db->prepare('UPDATE endpoints SET ip=:ip WHERE cert_sha256=:fp');$stmt->bindValue(':ip',$previous_ip,SQLITE3_TEXT);$stmt->bindValue(':fp',$fixture['fingerprint'],SQLITE3_TEXT);$stmt->execute();$db->exec("DELETE FROM identities WHERE ip='127.0.0.1'");}
	$db->close();if(is_resource($process)){proc_terminate($process);foreach($pipes as$pipe){if(is_resource($pipe)){fclose($pipe);}}proc_close($process);}
}
