<?php
/* Runs against an isolated helper DB and a loopback-only mTLS fixture. */
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
$root=realpath($argv[1]);$fixture=json_decode(file_get_contents($root.'/mock-fixture.json'),true);
function runtime_check($ok,$message){if(!$ok){throw new RuntimeException($message);}echo "PASS {$message}\n";}
function lookup($config){
	$process=proc_open(array('/usr/local/libexec/kontrol-identity-helper','-c',$config,'--lookup','127.0.0.1'),array(0=>array('pipe','r'),1=>array('pipe','w'),2=>array('pipe','w')),$pipes);
	fclose($pipes[0]);$result=stream_get_contents($pipes[1]);$error=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);
	if(proc_close($process)!==0){throw new RuntimeException('Helper failed: '.$error);}return $result;
}
function benchmark($config){
	$process=proc_open(array('/usr/local/libexec/kontrol-identity-helper','-c',$config),array(0=>array('pipe','r'),1=>array('pipe','w'),2=>array('pipe','w')),$pipes);
	$start=hrtime(true);for($i=0;$i<5000;$i++){fwrite($pipes[0],"127.0.0.1\n");if(strpos(fgets($pipes[1]),'OK ')!==0){throw new RuntimeException('Cached lookup failed.');}}
	$elapsed=(hrtime(true)-$start)/1e6;fclose($pipes[0]);stream_get_contents($pipes[1]);fclose($pipes[1]);fclose($pipes[2]);proc_close($process);return round($elapsed,1);
}
$process=null;$db=null;
try{
	$process=proc_open(array(PHP_BINARY,__DIR__.'/mock_winrm.php',$root,'15986'),array(0=>array('pipe','r'),1=>array('pipe','w'),2=>array('file',$root.'/mock-error.log','a')),$pipes);
	stream_set_timeout($pipes[1],5);runtime_check(trim(fgets($pipes[1]))==='READY','local mutually authenticated TLS fixture starts');
	$db=new SQLite3($root.'/helper-runtime.db');
	$db->exec("CREATE TABLE endpoints(cert_sha256 TEXT PRIMARY KEY,ip TEXT NOT NULL DEFAULT '',hostname TEXT NOT NULL,fqdn TEXT NOT NULL DEFAULT '',enrolled_at INTEGER NOT NULL,last_seen INTEGER NOT NULL DEFAULT 0,revoked INTEGER NOT NULL DEFAULT 0)");
	$db->exec("INSERT INTO endpoints(cert_sha256,ip,hostname,enrolled_at) VALUES('".$fixture['fingerprint']."','127.0.0.1','".$fixture['hostname']."',1)");
	// Let the new helper migrate the legacy schema before inserting metadata.
	$config=parse_ini_file(KONTROL_ID_CONF);$config['database']=$root.'/helper-runtime.db';$config['winrm_port']=15986;$config['enabled']='true';
	$ini='';foreach($config as$key=>$value){$ini.=$key.'='.$value."\n";}file_put_contents($root.'/helper-runtime.conf',$ini);
	$initial=lookup($root.'/helper-runtime.conf');runtime_check(strpos($initial,'tag=winrm')!==false&&stripos($initial,'joao')!==false,'legacy station uses real Windows username');
	$legacy_ms=benchmark($root.'/helper-runtime.conf');
	$stmt=$db->prepare('UPDATE endpoints SET registered_id=:id');$stmt->bindValue(':id',$fixture['id'],SQLITE3_TEXT);$stmt->execute();$db->exec('DELETE FROM identities');
	$assigned=lookup($root.'/helper-runtime.conf');runtime_check(strpos($assigned,'user='.$fixture['id'])!==false&&strpos($assigned,'tag=registered-id')!==false,'verified station returns assigned ID instead of Windows username');
	$requests_before=count(file($root.'/mock-requests.log'));
	$assigned_ms=benchmark($root.'/helper-runtime.conf');
	runtime_check(count(file($root.'/mock-requests.log'))===$requests_before,'5000 cached ID lookups add no WinRM requests');
	file_put_contents($root.'/benchmark.json',json_encode(array('legacy_5000_ms'=>$legacy_ms,'registered_5000_ms'=>$assigned_ms)));
	echo 'CACHE BENCHMARK legacy_ms='.$legacy_ms.' registered_ms='.$assigned_ms."\n";
	file_put_contents($root.'/helper-disabled.conf',str_replace('enabled=true','enabled=false',$ini));
	runtime_check(strpos(lookup($root.'/helper-disabled.conf'),'tag=disabled')!==false,'disabled identification cannot return registered ID');
	$db->exec("UPDATE endpoints SET cert_sha256='".str_repeat('E',64)."'");$db->exec('DELETE FROM identities');
	$unverified=lookup($root.'/helper-runtime.conf');runtime_check(strpos($unverified,'user=unknown')!==false&&strpos($unverified,'tag=needs-login')!==false,'unverified certificate cannot receive registered ID');
	foreach(array('transparent'=>true,'explicit_identity'=>true,'explicit'=>false,'explicit_no_identity'=>false,'transparent_no_identity'=>false)as$mode=>$expected){runtime_check(kontrol_id_endpoint_identity_mode(array('access_mode'=>$mode))===$expected,'identity-mode gate '.$mode);}
	echo "Helper runtime tests passed.\n";
}catch(Throwable $error){echo 'FAIL '.$error->getMessage()."\n";exit(1);}
finally{if($db){$db->close();}if(is_resource($process)){proc_terminate($process);foreach($pipes as$pipe){if(is_resource($pipe)){fclose($pipe);}}proc_close($process);}}
