<?php
/* Local integration fixture. Never listens outside loopback. */
$root=realpath($argv[1]);$port=(int)($argv[2]??15986);
$context=stream_context_create(array('ssl'=>array('local_cert'=>$root.'/mock-certificate.pem',
	'local_pk'=>$root.'/mock-key.pem','cafile'=>'/var/etc/kontrol-id/ca.pem',
	'verify_peer'=>true,'verify_peer_name'=>false,'allow_self_signed'=>false)));
$server=stream_socket_server('tls://127.0.0.1:'.$port,$errno,$error,STREAM_SERVER_BIND|STREAM_SERVER_LISTEN,$context);
if(!$server){fwrite(STDERR,"Mock TLS server failed: {$error}\n");exit(1);}
echo "READY\n";flush();
while(true){
	$client=@stream_socket_accept($server,2);if(!$client){continue;}stream_set_timeout($client,3);
	$headers='';while(($line=fgets($client))!==false&&strlen($headers)<16384){$headers.=$line;if(trim($line)===''){break;}}
	$length=preg_match('/Content-Length:\s*(\d+)/i',$headers,$match)?(int)$match[1]:0;
	while($length>0){$part=fread($client,min(8192,$length));if($part===false||$part===''){break;}$length-=strlen($part);}
	file_put_contents($root.'/mock-requests.log',"request\n",FILE_APPEND);
	$body='<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><p:Win32_ComputerSystem xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_ComputerSystem"><p:UserName>WORKGROUP\\joao</p:UserName></p:Win32_ComputerSystem></s:Body></s:Envelope>';
	fwrite($client,"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nConnection: close\r\nContent-Length: ".strlen($body)."\r\n\r\n".$body);fclose($client);
}
