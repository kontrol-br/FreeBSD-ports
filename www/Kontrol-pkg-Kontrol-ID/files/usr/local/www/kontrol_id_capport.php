<?php
$nocsrf = true;
require_once('/usr/local/pkg/kontrol_id.inc');
header('Content-Type: application/captive+json');
header('Cache-Control: no-store');
if (($_SERVER['HTTPS'] ?? '') !== 'on') { http_response_code(400); exit; }
$status = kontrol_id_access_status($_SERVER['REMOTE_ADDR'] ?? '');
$result = array('captive'=>$status['required'] && !$status['authorized']);
if ($result['captive']) { $result['user-portal-url'] = $status['portal'] . '?network=1'; }
elseif ($status['authorized']) { $result['seconds-remaining'] = max(0, $status['session']['expires']-time()); }
echo json_encode($result, JSON_UNESCAPED_SLASHES);
